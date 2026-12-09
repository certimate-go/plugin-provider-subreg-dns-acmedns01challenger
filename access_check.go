package main

import (
	"context"
	"log/slog"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
	"github.com/certimate-go/certimate/pkg/plugin"
)

var _ plugin.AccessChecker = (*server)(nil)

func (*server) CheckAccess(ctx context.Context, req *plugin.AccessCheckRequest, _ *slog.Logger) (*plugin.AccessCheckResult, error) {
	access, err := parseAccessConfig(req.AccessConfigJSON)
	if err != nil || access.validate() != nil {
		return &plugin.AccessCheckResult{
			Status:     plugin.AccessCheckStatusFailed,
			ReasonCode: core.ErrAccessCheckConfigInvalid.Error(),
			Items: []plugin.AccessCheckItem{
				{ID: core.AccessCheckItemConnect, Status: plugin.AccessCheckItemStatusSkipped},
				{ID: core.AccessCheckItemAuth, Status: plugin.AccessCheckItemStatusSkipped},
			},
		}, nil
	}
	ctx, cancel := accesschecker.WithBudget(ctx)
	defer cancel()
	result := probeAccess(ctx, access)
	items := make([]plugin.AccessCheckItem, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, plugin.AccessCheckItem{ID: item.Id, Status: item.Status})
	}
	return &plugin.AccessCheckResult{
		Status:      result.Status,
		ReasonCode:  result.ReasonCode,
		Items:       items,
		Diagnostics: result.Diagnostics,
	}, nil
}
