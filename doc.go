/*
Package slalib is the shared SLA engine of Subiz services (conversation,
ticket, record). It is a library embedded in each service, not a service: the
host keeps its own data, event store, sharding and Cassandra keyspace.

The engine owns scheduling (durable wakeups in sla_jobs), crash recovery,
policy storage and ranking (sla_policies), policy statistics and asynchronous
delivery of SLA transitions. The rules of one object type — eligibility,
policy matching, deadlines and the SLA projection on the object — live in a
Domain. ConversationDomain is built in; other services register their own.

Usage

	engine := slalib.New(serviceCtx, slalib.Options{
		Session:  session,           // keyspace must contain the README tables
		Keyspace: "convo",
		Adapter: slalib.Adapter{
			ReadObject:       readObject,       // latest object, nil if deleted
			ReadObjectEvents: readObjectEvents, // full history incl. SLA events
			OnSLAEvent:       onSLAEvent,       // persist StoredEvent(RecordEvent(e)), publish RecordEvent(e)
		},
		Domains: []slalib.Domain{slalib.ConversationDomain{}},
	})
	go engine.InitPolicyAccounts(serviceCtx, ownsAccount) // at startup
	...
	// On every business write, after persisting the object and its events:
	err := engine.ApplyChange(ctx, slalib.Object{AccountID: acc, Type: "conversation",
		ID: id, Revision: rev, Conversation: c}, now)

# Adding an object type

Implement Domain for the type (see ConversationDomain), register it in
Options.Domains, store policies with RecordType equal to Domain.Type(), and
carry the payload in the Object/Event field of the type (Ticket, Record).
The business calendar helpers AddBusinessTime and NextBusinessTime and the
event codec RecordEvent/ReadRecord are shared by all domains.

# Thiết kế

SLA dùng hai bảng trong keyspace của service (CQL trong README):

	sla_jobs (account_id text, hour bigint, id text, data blob,
	          PRIMARY KEY ((account_id, hour), id))
	sla_policies (account_id text, id text, data blob,
	              PRIMARY KEY (account_id, id))

sla_jobs chỉ chứa định danh object và thời điểm tính lại (hour = Due/3600000).
Mỗi object có tối đa hai row trong mỗi giờ: id "<type>:<object>:now" cho wakeup
đã đến hạn lúc ghi và "<type>:<object>:at" cho lần kiểm tra hẹn giờ. Ghi lại
cùng slot là ghi đè, nên số tombstone mỗi partition bị chặn theo số object chứ
không theo số lần ghi. Mỗi slot giữ Due sớm nhất; worker xóa đúng phiên bản đã lấy
bằng DELETE USING TIMESTAMP, phiên bản ghi sau vẫn còn.
Mỗi lần ghi job có TTL 90 ngày (7776000 giây).
Job thừa hoặc chạy muộn đều hợp lệ. Worker đọc object và events mới nhất;
thành công chỉ xóa các job đã lấy đầu lượt, lỗi giữ job để tính lại.
Cold start nạp job quá hạn trong 24 giờ, giờ hiện tại và giờ kế tiếp:
26 bucket theo partition key (account_id, hour), mỗi SELECT phân trang 100 rows.
Job có Due cũ hơn đúng 24 giờ bị bỏ qua, kể cả trong bucket biên.
Mỗi bucket chỉ scan một lần trong mỗi engine; sang giờ nạp thêm bucket kế
tiếp. Bucket đọc lỗi (ví dụ quá nhiều tombstone) bị bỏ qua, không retry, và
được báo bằng log.Track "sla-db-bug": SLA là phụ, không được đè tải Cassandra. Job đã nạp nhưng chưa xử lý xong được giữ để retry.
Job ngoài cửa sổ chỉ lưu DB tới lúc được nạp.

sla_policies lưu mỗi policy một row: id là policy ID, data là protobuf
header.SLAPolicy. Bốn field num_useds, num_breaches, last_used, last_breached được cập nhật
trong cache sau khi lưu event; mỗi 10 giây chỉ ghi policy có thống kê đổi.
Lỗi ghi được bỏ qua, không retry riêng. Thống kê chấp nhận drift khi có lỗi,
không có row thống kê theo object.
Policy được cache trong memory theo account sau lần đọc đầu (mọi type); ghi
policy của một type chỉ thay policy của type đó, cập nhật cache ngay. Mỗi engine mới nạp lại cache từ Cassandra.
Account không có policy của loại object thì engine không làm gì: không ghi
job, không init/recovery, không đọc events (chỉ một query sla_policies lần
đầu, sau đó dùng cache). Application còn dở khi xóa policy cuối cùng sẽ không
được kết thúc.

Events của service là lịch sử SLA (ví dụ conversation dùng convo.events với
PRIMARY KEY ((account_id, convo_id), event_id)). Metadata trong event giữ
revision và fingerprint; snapshot policy/calendar chỉ lưu ở event started bắt
đầu application (hoặc khi bản cũ đã quá 60 ngày, trước TTL 90 ngày), để
partition events của conversation sống lâu không phình theo số lượt khách
nhắn. RecordEvent giữ nguyên snapshot conversation để host publish (workflow
đọc custom fields); host lưu StoredEvent(ev), bản này bỏ các field SLA không
đọc (fields, ratings, analysis, media, routing...). Policy tối đa 16 KiB (JSON).
Event sla_updated không có target: domain phát nó khi lượt tính đổi
application hoặc projection mà không có transition nào (application chưa có
target mở, hay gỡ application không còn target mở). Nó mang snapshot object và,
với application mới, snapshot policy/calendar như event started; nếu không có
nó, thay đổi đó chỉ nằm trong memory và mất ở lượt Replay sau.
Breach được giữ lâu dài; event chẩn đoán có TTL 90 ngày từ RecordedAt.

Apply(ctx, object) tự đọc đủ events, dùng clock của engine và không đọc lại
object caller truyền. Caller phải lưu nghiệp vụ và events nguồn trước Apply.
Luật SLA của từng loại object nằm trong Domain đăng ký với engine (mặc định
ConversationDomain). Revision là phiên bản nghiệp vụ tăng dần; cập nhật từ
event SLA không tăng revision. Snapshot cũ hơn lịch sử SLA bị bỏ qua.

OnSLAEvent chạy bất đồng bộ trong goroutine: service chịu trách nhiệm lưu event,
giữ metadata và phát event. Lỗi callback được ghi log, không trả về Apply;
worker chờ kết quả và giữ job khi lỗi.
Job chỉ bị xóa sau khi toàn bộ callback của lượt worker thành công.
Engine ghi job trước callback. Conversation cập nhật SLA và member khi nhận event,
rồi lưu qua cache và hàng chờ ghi của service.

SLA chưa bắt đầu dùng lịch làm việc hiện tại. Nếu lịch đổi trước lúc job chạy,
engine tính lại giờ mở cửa và đặt job mới. Application đã bắt đầu dùng snapshot
policy/calendar trong event started còn lưu. Spam/đóng hủy target ngay cả ngoài
giờ làm việc, bỏ deadline nhưng giữ breach đã ghi. Khách nhắn thêm trong cùng
lượt chờ không dời deadline; trả lời đúng deadline hoặc muộn vẫn tính breach.

New khởi động worker theo service context; InitAccount load từng account
và khôi phục job. Khi khởi động, service gọi InitPolicyAccounts để nạp sẵn mọi
account có policy thuộc shard của mình, để deadline của account không có
traffic sau restart vẫn được xử lý đúng giờ. Ghi nghiệp vụ dùng ApplyChange:
wakeup bền vững được ghi trước, và nếu lần tính ngay không sinh transition thì
wakeup được tiêu thụ luôn, worker không tính lại lần hai. Mỗi account có một
shard sở hữu việc ghi, không dùng CAS/LWT.
Callback async tự lấy khóa object và không gọi ngược Apply.

Ví dụ trong giờ làm việc, SLA phản hồi 5 phút:

```mermaid
sequenceDiagram

	participant C as Conversation
	participant S as SLA engine
	participant D as SLA tables
	participant W as Worker
	Note over C,W: 10:00 khách gửi tin
	C->>C: Lưu object và message event
	C->>S: Apply(ctx, object)
	S->>C: ReadObjectEvents
	S->>S: Chọn policy/calendar, tính hạn 10:05
	S->>D: Ghi job tính lại
	S->>C: OnSLAEvent(started): lưu và phát bất đồng bộ
	S->>D: Ghi job deadline
	C->>C: Cập nhật SLA và member từ event
	S-->>C: Kết quả Apply
	Note over C,W: 10:05 job thức dậy
	W->>C: ReadObject
	W->>S: Tính lại object
	S->>C: ReadObjectEvents
	alt Spam hoặc đóng
	    S->>C: OnSLAEvent(cancelled)
	else Đã trả lời trước hạn
	    S->>C: OnSLAEvent(completed)
	else Vẫn chờ và đến hạn
	    S->>C: OnSLAEvent(breached)
	end
	C->>C: Cập nhật SLA và member từ event
	S-->>W: Kết quả tính lại
	W->>D: Xóa job đã lấy nếu thành công
	Note over C,W: 10:07 agent trả lời sau breach
	C->>C: Lưu reply và object
	C->>S: Apply(ctx, object)
	S->>C: ReadObjectEvents
	S->>C: OnSLAEvent(completed): giữ breach đã ghi
	C->>C: Cập nhật cache: xóa deadline

```
*/
package slalib
