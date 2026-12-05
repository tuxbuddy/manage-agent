// Copyright (C) 2024 OpenCloudOS
// License: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"fmt"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"gitee.com/OpenCloudOS/ocmanager/tms/pkg/protocol"
	pb "gitee.com/OpenCloudOS/ocmanager/tms/proto/task"
	"github.com/yi-nology/manage-agent/internal/filepull"
	"github.com/yi-nology/manage-agent/internal/taskrunner"
	"github.com/yi-nology/manage-agent/internal/upgrade"
)

// frameWriter is the minimal subset of *connector.Connector used by adapters.
type frameWriter interface {
	SendFrame(f *protocol.Frame) error
}

// sendCmdAck marshals a CmdAckPayload into a TypeCmdAck frame and sends it.
func sendCmdAck(fw frameWriter, ack *pb.CmdAckPayload) error {
	body, err := proto.Marshal(ack)
	if err != nil {
		return fmt.Errorf("reporter_adapter: marshal CmdAckPayload: %w", err)
	}
	return fw.SendFrame(&protocol.Frame{
		Type:    protocol.TypeCmdAck,
		Version: protocol.ProtocolVersion,
		Payload: body,
	})
}

// ---------------------------------------------------------------------------
// taskrunner.Reporter adapter
// ---------------------------------------------------------------------------

// runnerReporter adapts taskrunner.Report → CmdAck frame.
type runnerReporter struct {
	fw  frameWriter
	log *zap.Logger
}

func (r *runnerReporter) ReportTaskStatus(_ context.Context, taskID string, _ uint64, rpt taskrunner.Report) error {
	result, err := json.Marshal(rpt)
	if err != nil {
		r.log.Warn("runnerReporter: marshal result failed", zap.Error(err))
		result = nil
	}
	ack := &pb.CmdAckPayload{
		TaskId:       taskID,
		Success:      rpt.Status == taskrunner.StatusSuccess,
		ErrorMessage: rpt.ErrorMessage,
		Result:       result,
	}
	if err := sendCmdAck(r.fw, ack); err != nil {
		r.log.Warn("runnerReporter: send CmdAck failed",
			zap.String("task_id", taskID), zap.Error(err))
		return err
	}
	r.log.Debug("runnerReporter: CmdAck sent",
		zap.String("task_id", taskID), zap.String("status", rpt.Status))
	return nil
}

// ---------------------------------------------------------------------------
// upgrade.Reporter adapter
// ---------------------------------------------------------------------------

// upgradeReporter adapts upgrade.Report → CmdAck frame.
type upgradeReporter struct {
	fw  frameWriter
	log *zap.Logger
}

func (r *upgradeReporter) ReportTaskStatus(_ context.Context, taskID string, _ uint64, rpt upgrade.Report) error {
	result, err := json.Marshal(rpt)
	if err != nil {
		r.log.Warn("upgradeReporter: marshal result failed", zap.Error(err))
		result = nil
	}
	ack := &pb.CmdAckPayload{
		TaskId:       taskID,
		Success:      rpt.Status == upgrade.StatusOK || rpt.Status == upgrade.StatusAlreadyLatest,
		ErrorMessage: rpt.Detail,
		Result:       result,
	}
	if err := sendCmdAck(r.fw, ack); err != nil {
		r.log.Warn("upgradeReporter: send CmdAck failed",
			zap.String("task_id", taskID), zap.Error(err))
		return err
	}
	r.log.Debug("upgradeReporter: CmdAck sent",
		zap.String("task_id", taskID), zap.String("status", rpt.Status))
	return nil
}

// ---------------------------------------------------------------------------
// filepull.Reporter adapter
// ---------------------------------------------------------------------------

// filepullReporter adapts filepull.Report → CmdAck frame.
type filepullReporter struct {
	fw  frameWriter
	log *zap.Logger
}

func (r *filepullReporter) ReportTaskStatus(_ context.Context, taskID string, _ uint64, rpt filepull.Report) error {
	result, err := json.Marshal(rpt)
	if err != nil {
		r.log.Warn("filepullReporter: marshal result failed", zap.Error(err))
		result = nil
	}
	ack := &pb.CmdAckPayload{
		TaskId:       taskID,
		Success:      rpt.Status == filepull.StatusOK,
		ErrorMessage: rpt.Detail,
		Result:       result,
	}
	if err := sendCmdAck(r.fw, ack); err != nil {
		r.log.Warn("filepullReporter: send CmdAck failed",
			zap.String("task_id", taskID), zap.Error(err))
		return err
	}
	r.log.Debug("filepullReporter: CmdAck sent",
		zap.String("task_id", taskID), zap.String("status", rpt.Status))
	return nil
}
