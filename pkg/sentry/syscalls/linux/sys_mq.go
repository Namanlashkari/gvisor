// Copyright 2021 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package linux

import (
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/mqfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/mq"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/waiter"
)

// MqOpen implements mq_open(2).
func MqOpen(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	nameAddr := args[0].Pointer()
	flag := args[1].Int()
	mode := args[2].ModeT()
	attrAddr := args[3].Pointer()

	name, err := t.CopyInString(nameAddr, mq.MaxName)
	if err != nil {
		return 0, nil, err
	}

	rOnly := flag&linux.O_RDONLY == linux.O_RDONLY
	wOnly := flag&linux.O_WRONLY == linux.O_WRONLY
	readWrite := flag&linux.O_RDWR == linux.O_RDWR

	create := flag&linux.O_CREAT == linux.O_CREAT
	exclusive := flag&linux.O_EXCL == linux.O_EXCL
	block := flag&linux.O_NONBLOCK != linux.O_NONBLOCK

	var attr linux.MqAttr
	var attrPtr *linux.MqAttr
	if attrAddr != 0 {
		if _, err := attr.CopyIn(t, attrAddr); err != nil {
			return 0, nil, err
		}
		attrPtr = &attr
	}

	opts := openOpts(name, rOnly, wOnly, readWrite, create, exclusive, block)

	r := t.IPCNamespace().PosixQueues()
	queue, err := r.FindOrCreate(t, opts, linux.FileMode(mode), attrPtr)
	if err != nil {
		return 0, nil, err
	}
	defer queue.DecRef(t)

	fd, err := t.NewFDFrom(0, queue, kernel.FDFlags{
		CloseOnExec: flag&linux.O_CLOEXEC != 0,
	})
	if err != nil {
		return 0, nil, err
	}
	return uintptr(fd), nil, nil
}

// MqUnlink implements mq_unlink(2).
func MqUnlink(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	nameAddr := args[0].Pointer()
	name, err := t.CopyInString(nameAddr, mq.MaxName)
	if err != nil {
		return 0, nil, err
	}
	return 0, nil, t.IPCNamespace().PosixQueues().Remove(t, name)
}

// MqTimedsend implements mq_timedsend(2).
func MqTimedsend(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	mqdes := args[0].Int()
	msgAddr := args[1].Pointer()
	msgLen := args[2].SizeT()
	prio := args[3].Uint()
	timeoutAddr := args[4].Pointer()

	deadline, haveDeadline, err := copyInMqTimeout(t, timeoutAddr)
	if err != nil {
		return 0, nil, err
	}
	if prio >= linux.MQ_PRIO_MAX {
		return 0, nil, linuxerr.EINVAL
	}
	file, q, err := getMqView(t, mqdes)
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)
	if !file.IsWritable() {
		return 0, nil, linuxerr.EBADF
	}
	if uint64(msgLen) > uint64(q.Attr().MqMsgsize) {
		return 0, nil, linuxerr.EMSGSIZE
	}

	msg := &mq.Message{
		Text:     make([]byte, msgLen),
		Priority: prio,
	}
	if _, err := t.CopyInBytes(msgAddr, msg.Text); err != nil {
		return 0, nil, err
	}
	return 0, nil, mqWait(t, file, waiter.WritableEvents, haveDeadline, deadline, func() error {
		return q.Send(msg)
	})
}

// MqTimedreceive implements mq_timedreceive(2).
func MqTimedreceive(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	mqdes := args[0].Int()
	msgAddr := args[1].Pointer()
	msgLen := args[2].SizeT()
	prioAddr := args[3].Pointer()
	timeoutAddr := args[4].Pointer()

	deadline, haveDeadline, err := copyInMqTimeout(t, timeoutAddr)
	if err != nil {
		return 0, nil, err
	}
	file, q, err := getMqView(t, mqdes)
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)
	if !file.IsReadable() {
		return 0, nil, linuxerr.EBADF
	}
	if uint64(msgLen) < uint64(q.Attr().MqMsgsize) {
		return 0, nil, linuxerr.EMSGSIZE
	}

	var msg *mq.Message
	if err := mqWait(t, file, waiter.ReadableEvents, haveDeadline, deadline, func() error {
		var err error
		msg, err = q.Receive()
		return err
	}); err != nil {
		return 0, nil, err
	}
	// The message is no longer in the queue, even if the copies below fail.
	if prioAddr != 0 {
		prio := primitive.Uint32(msg.Priority)
		if _, err := prio.CopyOut(t, prioAddr); err != nil {
			return 0, nil, err
		}
	}
	if _, err := t.CopyOutBytes(msgAddr, msg.Text); err != nil {
		return 0, nil, err
	}
	return uintptr(len(msg.Text)), nil, nil
}

// MqGetsetattr implements mq_getsetattr(2).
func MqGetsetattr(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
	mqdes := args[0].Int()
	newAddr := args[1].Pointer()
	oldAddr := args[2].Pointer()

	var newAttr linux.MqAttr
	if newAddr != 0 {
		if _, err := newAttr.CopyIn(t, newAddr); err != nil {
			return 0, nil, err
		}
		if newAttr.MqFlags&^linux.O_NONBLOCK != 0 {
			return 0, nil, linuxerr.EINVAL
		}
	}
	file, q, err := getMqView(t, mqdes)
	if err != nil {
		return 0, nil, err
	}
	defer file.DecRef(t)

	oldAttr := q.Attr()
	flags := file.StatusFlags()
	oldAttr.MqFlags = int64(flags & linux.O_NONBLOCK)
	if newAddr != 0 {
		flags = flags&^linux.O_NONBLOCK | uint32(newAttr.MqFlags)
		if err := file.SetStatusFlags(t, t.Credentials(), flags); err != nil {
			return 0, nil, err
		}
	}
	if oldAddr != 0 {
		if _, err := oldAttr.CopyOut(t, oldAddr); err != nil {
			return 0, nil, err
		}
	}
	return 0, nil, nil
}

// copyInMqTimeout copies in the absolute CLOCK_REALTIME timeout at addr. It
// returns false if addr is 0, which means that there is no timeout.
func copyInMqTimeout(t *kernel.Task, addr hostarch.Addr) (ktime.Time, bool, error) {
	if addr == 0 {
		return ktime.Time{}, false, nil
	}
	ts, err := copyTimespecIn(t, addr)
	if err != nil {
		return ktime.Time{}, false, err
	}
	if !ts.Valid() {
		return ktime.Time{}, false, linuxerr.EINVAL
	}
	return ktime.FromTimespec(ts), true, nil
}

// getMqView returns the file description for mqdes and the message queue view
// of it. The caller must call DecRef on the file description.
func getMqView(t *kernel.Task, mqdes int32) (*vfs.FileDescription, mq.View, error) {
	file := t.GetFile(mqdes)
	if file == nil {
		return nil, nil, linuxerr.EBADF
	}
	q, ok := mqfs.ViewOf(file)
	if !ok {
		file.DecRef(t)
		return nil, nil, linuxerr.EBADF
	}
	return file, q, nil
}

// mqWait calls op until it returns an error other than
// linuxerr.ErrWouldBlock. Between calls, it waits for events in mask on file.
// If haveDeadline is true, it returns ETIMEDOUT when the deadline passes. It
// returns ERESTARTSYS if a signal interrupts the wait. It does not wait if
// file has O_NONBLOCK.
func mqWait(t *kernel.Task, file *vfs.FileDescription, mask waiter.EventMask, haveDeadline bool, deadline ktime.Time, op func() error) error {
	err := op()
	if !linuxerr.Equals(linuxerr.ErrWouldBlock, err) || file.StatusFlags()&linux.O_NONBLOCK != 0 {
		return err
	}

	e, ch := waiter.NewChannelEntry(mask)
	if err := file.EventRegister(&e); err != nil {
		return err
	}
	defer file.EventUnregister(&e)
	for {
		if err := op(); !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			return err
		}
		if err := t.BlockWithDeadlineFrom(ch, t.Kernel().RealtimeClock(), haveDeadline, deadline); err != nil {
			return linuxerr.ConvertIntr(err, linuxerr.ERESTARTSYS)
		}
	}
}

func openOpts(name string, rOnly, wOnly, readWrite, create, exclusive, block bool) mq.OpenOpts {
	var access mq.AccessType
	switch {
	case readWrite:
		access = mq.ReadWrite
	case wOnly:
		access = mq.WriteOnly
	case rOnly:
		access = mq.ReadOnly
	}

	return mq.OpenOpts{
		Name:      name,
		Access:    access,
		Create:    create,
		Exclusive: exclusive,
		Block:     block,
	}
}
