package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"

	"github.com/onlyprints/onlyprints-bridge/internal/bridge/adapter"
	"github.com/onlyprints/onlyprints-bridge/internal/bridge/publisher"
	"github.com/onlyprints/onlyprints-bridge/internal/platform/crypto"
	"github.com/onlyprints/onlyprints-bridge/internal/protocol/bridgev1"
)

type Actions struct {
	Verifier   *publisher.Verifier
	Adapters   []adapter.PrinterAdapter
	Key        ed25519.PrivateKey
	Controller *publisher.Controller
}

func (a Actions) Handle(ctx context.Context, env *crypto.SignedEnvelope) (*crypto.SignedEnvelope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd, err := a.Verifier.Verify(env)
	if err != nil {
		return nil, err
	}
	p := cmd.Blink
	if p == nil {
		if a.Controller == nil {
			return nil, publisher.ErrBadPayload
		}
		return nil, a.Controller.ApplyVerifiedContext(ctx, cmd)
	}
	if len(a.Key) != ed25519.PrivateKeySize {
		return nil, publisher.ErrBadPayload
	}
	out := bridgev1.CommandResult{V: 1, CommandID: p.CommandID, ChannelID: p.ChannelID, DeviceID: p.DeviceID, Status: "rejected", Code: "no_adapter"}
	for _, ad := range a.Adapters {
		if ad.LocalRef() != p.PrinterRef {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r, err := ad.ExecuteAction(ctx, adapter.ActionRequest{CommandID: p.CommandID, Action: p.Action, Params: p.Params})
		out.Code = "action_failed"
		if err == nil && r != nil {
			if r.Status == "completed" && r.Restored {
				out.Status = "completed"
				out.Code = "ok"
			}
			switch r.Code {
			case "disabled", "invalid_params", "rate_limit", "state_unknown", "stage_denied", "restore_failed", "action_not_allowed":
				out.Code = r.Code
			}
			if r.PriorState == "on" || r.PriorState == "off" {
				out.PriorState = r.PriorState
			}
			out.Restored = r.Restored
		}
		break
	}
	return crypto.SignEnvelope(a.Key, crypto.DSTCommandResult, crypto.KeyID(a.Key.Public().(ed25519.PublicKey)), out)
}

func (c *Client) SendResult(ctx context.Context, env *crypto.SignedEnvelope) error {
	raw, err := json.Marshal(bridgev1.CommandResultMessage{Type: bridgev1.TypeCommandResult, Envelope: env})
	if err != nil {
		return err
	}
	return c.writeText(ctx, raw)
}
