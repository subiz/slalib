package slalib

import (
	"time"

	"github.com/subiz/header"
	apb "github.com/subiz/header/account"
)

const slaTestNow = int64(1800000000000)

var slaIntegrationStart = time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC).UnixMilli()

func slaTestConversation() *header.Conversation {
	return &header.Conversation{AccountId: "ac_sla", Id: "cs_sla", Created: slaTestNow, UnrepliedAt: slaTestNow, State: "active", Touchpoint: &header.Touchpoint{Channel: "website"}}
}

func slaTestMessage(id, typ string, at int64) *header.Event {
	return &header.Event{Id: id, Type: "message_sent", Created: at, EventTime: at, By: &header.By{Id: map[string]string{"agent": "ag_sla", "user": "us_sla", "bot": "bb_sla", "workflow": "wf_sla", "dummy": "page_sla"}[typ], Type: typ}, Data: &header.Data{Message: &header.Message{Text: "hello"}}}
}

func slaTestChannelFilter(channels ...string) *apb.ConvoFilter {
	f := &apb.ConvoFilter{}
	for _, channel := range channels {
		f.Conditions = append(f.Conditions, &apb.ConvoFilterCondition{Key: new("touchpoint"), TouchpointChannel: new(channel)})
	}
	return f
}
