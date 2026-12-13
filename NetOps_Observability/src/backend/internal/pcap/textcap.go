// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package pcap

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// textcap.go — the platform whose capture is text. A Cisco SD-WAN vEdge runs
// tcpdump, shows it on the screen and offers no file and no packet bytes, so
// what is stored is what tcpdump printed, and the download is a .txt file.

var (
	errText      = errors.New("the capture did not run to its end")
	tcpdumpTotal = regexp.MustCompile(`([0-9]{1,9}) packets? captured`)
)

// textCapture checks that the output is a whole tcpdump run, and counts its
// packets. tcpdump ends with its totals; without them the run was cut short and
// must not look like a quiet interface.
func textCapture(out string, maxBytes int64) ([]byte, int, error) {
	all := tcpdumpTotal.FindAllStringSubmatch(out, -1)
	if len(all) == 0 {
		return nil, 0, fmt.Errorf("%w; the device answered: %s", errText, lastLine(out))
	}
	if int64(len(out)) > maxBytes {
		return nil, 0, ErrTooLarge
	}
	n, err := strconv.Atoi(all[len(all)-1][1])
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errText, err)
	}
	return []byte(strings.TrimRight(out, "\n") + "\n"), n, nil
}

var vpnLine = regexp.MustCompile(`^vpn ([0-9]{1,5})$`)

// findVPN reads which VPN an interface is in from a Viptela configuration:
//
//	vpn 0
//	 interface ge0/0
func findVPN(config, iface string) (string, error) {
	vpn := ""
	for line := range strings.Lines(config) {
		line = strings.TrimRight(line, " \r\n")
		if line != "" && line[0] != ' ' {
			vpn = ""
			if m := vpnLine.FindStringSubmatch(line); m != nil {
				vpn = m[1]
			}
			continue
		}
		if vpn != "" && line == " interface "+iface {
			return vpn, nil
		}
	}
	return "", fmt.Errorf("interface %s is in no VPN of the device's configuration", iface)
}
