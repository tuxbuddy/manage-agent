// Probe the version range of a test agent without registering a plugin.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const marker = "__sdk_handshake__"

func check(socket string) error {
	const size = 64 + 4
	c, err := net.DialTimeout("unix", socket, 4*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	raw := []byte(`{"plugin":"version_probe","sdk_version":2}`)
	frame := make([]byte, size+len(raw))
	copy(frame, marker)
	binary.BigEndian.PutUint32(frame[64:size], uint32(len(raw)))
	copy(frame[size:], raw)
	if _, err = c.Write(frame); err != nil {
		return err
	}
	head := make([]byte, size)
	if _, err = io.ReadFull(c, head); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(head[64:])
	if !bytes.Equal(bytes.TrimRight(head[:64], "\x00"), []byte(marker)) || n > 4096 {
		return fmt.Errorf("unexpected handshake frame")
	}
	var response struct {
		OK     *bool  `json:"ok"`
		Min    int    `json:"min_supported"`
		Max    int    `json:"max_supported"`
		Reason string `json:"reason"`
	}
	body := make([]byte, n)
	if _, err = io.ReadFull(c, body); err != nil {
		return err
	}
	if err = json.Unmarshal(body, &response); err != nil {
		return err
	}
	if response.OK == nil || *response.OK || response.Min != 1 || response.Max != 1 || response.Reason == "" {
		return fmt.Errorf("expected rejection of wire version 2 with supported range [1,1]")
	}
	fmt.Println(response.Reason)
	return nil
}
func main() {
	if len(os.Args) != 2 || os.Args[1] == "" {
		fmt.Fprintln(os.Stderr, "usage: unsupported-sdk <test socket>")
		os.Exit(2)
	}
	if err := check(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
