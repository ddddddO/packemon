package generator

import (
	"context"

	"github.com/ddddddO/packemon"
	"github.com/rivo/tview"
)

var checkedCalcICMPv6EchoRequestEchoReplyChecksum = true

func (g *generator) icmpv6EchoRequestEchoReplyForm() *tview.Form {
	scratchAssembler := &packemon.ScratchICMPv6EchoAssembler{}
	var assembler packemon.Assembler = scratchAssembler
	icmpForm, collectValues := buildDynamicForm(assembler, "ICMPv6", "This section generates ICMPv6 Echo Request or Echo Reply messages.", nil)

	g.sender.registerApplyForm("ICMPv6", func() error {
		values := collectValues()
		icmp, err := scratchAssembler.AssembleICMPv6Echo(values)
		if err != nil {
			return err
		}
		calc, err := boolFromValues(values, "calc_checksum")
		if err != nil {
			return err
		}
		checkedCalcICMPv6EchoRequestEchoReplyChecksum = calc
		g.sender.packets.icmpv6EchoRequestEchoReply = icmp
		return nil
	})

	icmpForm.
		AddButton("Send!", func() {
			if err := g.sender.sendLayer4(context.TODO()); err != nil {
				g.addErrPage(err)
			}
		}).
		AddButton("Quit", func() {
			g.app.Stop()
		})

	return icmpForm
}
