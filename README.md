> Public portfolio edition. Actual network addresses, accounts, secrets and unique device identifiers are withheld; the address examples are documentation-only.

# Centralized Multivendor Switch Syslog & Automated Incident Notifications
Lab 10 | Enterprise Branch Office & IT Support Homelab | 22 December 2026

## 01 — The challenge: two switches, one operations view
At the start of this lab, the Cisco SG220-50 was already sending logs to Ubuntu, and both Cisco and Dell PowerConnect 6248 were monitored through an existing SNMPv3/Prometheus stack. The goal was not to redo prior RADIUS, TACACS+, Layer 3, or SNMP projects. The goal was to see events from both physical switches in one searchable console, validate real network failures, and receive meaningful email alerts without drowning in recurring Cisco fan messages.

Architecture: Cisco SG220-50 (192.0.2.2) and Dell PC6248 (192.0.2.3) send UDP/514 syslog to Ubuntu (192.0.2.11). rsyslog classifies by source address and writes a separate file per switch. Grafana Alloy tails the files, attaches vendor/device labels, extracts the source timestamp, and pushes to Loki over loopback. Grafana queries Loki over loopback and evaluates link-down alerts; Gmail SMTP delivers notification emails. Existing Prometheus/SNMP polling remains independent.

In this public edition, all non-loopback addresses below are fictional RFC 5737 documentation examples, not reachable endpoints. The illustrated management LAN is 192.0.2.0/24, gateway 192.0.2.1. The T480 was moved to the IT VLAN (198.51.100.50), Dell L3 IT SVI 198.51.100.1, Fedora test client 203.0.113.10 on Dell port 1/0/7, Proxmox 192.0.2.13 on Cisco GigabitEthernet3, Debian 203.0.113.12. Ubuntu uses a separate transit address 198.51.100.254 for the temporary GUI jump. The device roles are accurate; the example addresses are not the actual network.

The physical equipment was part of the evidence, not just a collection of screenshots. The newly supplied camera sequence shows the switch faceplates, cables and system/port LEDs. These photographs do not include reliable capture timestamps, so the exact incident times below come from the timestamped syslog, Grafana history and email evidence rather than the camera filenames.

### Baseline: Cisco system and port indicators
Before conducting controlled disruptions, identify the physical switch and distinguish the system LED from individual Ethernet link/activity LEDs. The first three camera angles show attached cables, several green port indicators and changing system-indicator appearances. The fan-related interpretation must come from the corresponding syslog messages, not the LED color alone.
![Cisco baseline: green system LED and connected Ethernet ports.](images/Part_01/C01.png)

**C01 — Cisco baseline: green system LED and connected Ethernet ports.** Shows the physical equipment in service before controlled failures; the LED alone is not a fan-health diagnosis.

![Cisco front panel: system indicator briefly unlit, links remain illuminated.](images/Part_01/C02.png)

**C02 — Cisco front panel: system indicator briefly unlit, links remain illuminated.** Different visible indicator states corroborate the owner’s observation of a blinking status light.

![Cisco front panel: amber system indicator and active ports.](images/Part_01/C03.png)

**C03 — Cisco front panel: amber system indicator and active ports.** The amber condition is documented rather than ignored in the evidence; fan alerts remain dashboard-visible.

Success criteria: preserve Cisco collection, onboard Dell without replacing existing rules; reproduce link-down and link-up, STP convergence and authorization events; prove logs appear in file, Loki and Grafana; verify automatic email alerts and return to Normal; confirm existing infrastructure still works. Final evidence includes screenshots from the actual lab and supplemental Dell exports. All timestamps in the story explicitly distinguish local Eastern time (EST, UTC−5) and UTC where relevant.

## 02 — Inspect first; avoid breaking the working collector
Ubuntu was already listening on UDP/514 for Cisco and had a separate TCP logging configuration for Linux. The Cisco file existed and was actively growing. The existing Cisco-specific ruleset ended with stop, so a Dell packet could reach the listener and still be discarded. Inspect the network and rsyslog configuration before touching it. Commands used or consolidated from the inspection:
```bash
ip -br addr
ip -4 route
sudo ss -tulnp | grep ':514'
sudo ls -l /etc/rsyslog.d
sudo grep -RIlE 'imudp|imtcp|514|cisco' /etc/rsyslog.conf /etc/rsyslog.d
sudo cat /etc/rsyslog.d/20-cisco-switch.conf
sudo ufw status numbered
sudo rsyslogd -N1
sudo stat /var/log/cisco-sw1.log
sudo tail -n 10 /var/log/cisco-sw1.log
```
The design deliberately retained the existing UDP input bound to 192.0.2.11:514 and existing Cisco ruleset. The Dell sender was added as a second source, with one source-specific firewall rule. No external syslog listener was opened to the internet.

## 03 — Extend rsyslog, then confront the first failure
Back up the current collector configuration; insert Dell's filter just before the existing single stop sentinel. Use the structure checks before writing and restore the original config if validation fails.
```bash
sudo bash <<'SH'
set -euo pipefail
umask 077
FILE=/etc/rsyslog.d/20-cisco-switch.conf
BACKUP="/root/syslog-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP"
cp -a "$FILE" "$BACKUP/"
python3 <<'PY'
from pathlib import Path
p = Path("/etc/rsyslog.d/20-cisco-switch.conf")
original = p.read_text()
if '192.0.2.3' in original:
    raise SystemExit("Dell configuration already exists. Stopping.")
marker = "    stop\n"
if original.count(marker) != 1:
    raise SystemExit("Unexpected configuration structure. Stopping.")
dell = '''
    if ($fromhost-ip == "192.0.2.3") then {
        action(type="omfile" file="/var/log/dell-pc6248.log")
    }
'''
p.write_text(original.replace(marker, dell + marker, 1))
PY
if ! rsyslogd -N1; then
    cp -a "$BACKUP/20-cisco-switch.conf" "$FILE"
    exit 1
fi
SH
sudo ufw allow proto udp from 192.0.2.3 to 192.0.2.11 port 514 comment 'Dell PC6248 Syslog'
sudo systemctl restart rsyslog
systemctl is-active rsyslog
sudo ss -tulnp | grep ':514'
sudo ufw status numbered
```
On the Dell privileged CLI, inspect support for remote logging and configure the collector. The existing Cisco configuration was not replaced.
```text
show logging
show logging ?
show syslog-servers
configure
logging ?
logging 192.0.2.11 ?
logging 192.0.2.11
logging on
end
show syslog-servers
```
Challenge: no Dell log file appeared even after remote logging was enabled. Rather than guessing, capture UDP traffic at the server. The capture on any saw packets from the Dell, including duplicate observations of some bridged traffic. A capture duplicate is not evidence of duplicate switch events.
```bash
sudo ls -lh /var/log/dell-pc6248.log
sudo tcpdump -ni br-lan -c 10 'udp dst port 514 and src host 192.0.2.3'
sudo timeout 90 tcpdump -ni any -l 'udp dst port 514 and src host 192.0.2.3'
sudo journalctl -u rsyslog -n 80 --no-pager
id syslog
```
The capture proved the network path and switch sender worked. The rsyslog journal exposed an open error: Permission denied. The process could not create the destination in /var/log. Correct the file ownership, not the entire directory.
```bash
sudo touch /var/log/dell-pc6248.log
sudo chown syslog:adm /var/log/dell-pc6248.log
sudo chmod 640 /var/log/dell-pc6248.log
sudo -u syslog test -w /var/log/dell-pc6248.log && echo writable
sudo tail -F /var/log/dell-pc6248.log
```
The corrected file received Dell logs. The test client on port 1/0/7 was deliberately disconnected and reconnected: 17:37:06 UTC link down, 17:37:20 link up, 17:37:42 forwarding/VLAN 30 link up. The physical interruption lasted 14 seconds; the post-link-up convergence was approximately 22 seconds. Dell also recorded authorization transitions and RADIUS accounting errors. These accounting errors are not proof that 802.1X authentication failed; an authorized status was independently recorded. Prior AAA configuration is outside this lab's scope.
### Follow the failed collector from wire to file
![Collector inspection: existing Cisco file, missing Dell destination and packet-capture attempt.](images/Part_02/E149.png)

**E149 — Collector inspection: existing Cisco file, missing Dell destination and packet-capture attempt.** This establishes the initial evidence gap: an existing working source and a missing new destination.

![Packet capture establishes incoming remote syslog from the Dell switch.](images/Part_02/E150.png)

**E150 — Packet capture establishes incoming remote syslog from the Dell switch.** This rules out total transport failure and narrows the diagnosis to local handling.

![Continued packet capture confirms transport; the destination file still required remediation.](images/Part_02/E151.png)

**E151 — Continued packet capture confirms transport; the destination file still required remediation.** Packets reaching the interface are insufficient unless the collector persists them.
Although the UDP datagrams reached Ubuntu, the missing file proved that network delivery and filesystem ingestion were different checkpoints. The rsyslog journal revealed the file-open error; the protected-file remediation restored ingestion.
![rsyslog permission error and creation of the protected writable log file.](images/Part_02/E152.png)

**E152 — rsyslog permission error and creation of the protected writable log file.** Correcting ownership and permissions is the remediation for the observed write failure.
### Demonstrate Dell port events with physical evidence
The Dell's front panel shows the populated ports before a controlled access-port test. Two connected views establish the baseline; a subsequent view shows the yellow connector absent from the tested upper-row port while the other links remain present. These camera states illustrate the physical experiment; the precise timing belongs to the recorded logs.
![Dell baseline: yellow access-port cable seated.](images/Part_01/C04.png)

**C04 — Dell baseline: yellow access-port cable seated.** Other connected ports and activity lights demonstrate an intact starting condition.

![Closer Dell baseline showing yellow connector.](images/Part_01/C05.png)

**C05 — Closer Dell baseline showing yellow connector.** The closer angle establishes the connector position before removal.

![Dell after cable removal: yellow connector absent.](images/Part_01/C06.png)

**C06 — Dell after cable removal: yellow connector absent.** Other cables remain connected; compare with the link-down and authorization logs immediately below.
The newly created log file recorded the interruption, including the physical link and authorization events. This verifies the repaired collector at the application layer rather than relying on a green LED alone.
![Dell file receives authorization, physical link and local event messages.](images/Part_02/E153.png)

**E153 — Dell file receives authorization, physical link and local event messages.** The collector now records actual events, confirming the remediation rather than merely a running service.
The next physical photograph shows the yellow connector seated again. Link-up and spanning-tree convergence in the log establish logical recovery; a connected plug alone cannot prove forwarding.
![Dell after return: yellow connector seated again.](images/Part_01/C07.png)

**C07 — Dell after return: yellow connector seated again.** Physical reattachment precedes the centrally recorded link-up and STP transition evidence.
![Subsequent Dell link recovery and spanning-tree events confirm continued receipt.](images/Part_02/E154.png)

**E154 — Subsequent Dell link recovery and spanning-tree events confirm continued receipt.** Recovery messages demonstrate continued writes after the initial correction.

## 04 — Make retention survive rotation
The next risk was that the next rotation would recreate an unwritable file. The Cisco policy already used daily rotation, 30 archives, compression and size control. Replicate it for Dell, retaining ownership and the HUP instruction.
```bash
sudo cat /etc/logrotate.d/cisco-sw1
sudo sed 's|/var/log/cisco-sw1.log|/var/log/dell-pc6248.log|' /etc/logrotate.d/cisco-sw1 | sudo tee /etc/logrotate.d/dell-pc6248 >/dev/null
sudo chmod 644 /etc/logrotate.d/dell-pc6248
sudo logrotate -d /etc/logrotate.d/dell-pc6248
sudo logrotate -vf /etc/logrotate.d/dell-pc6248
sudo ls -lh /var/log/dell-pc6248.log*
sudo -u syslog test -w /var/log/dell-pc6248.log
sudo tail -F /var/log/dell-pc6248.log
```
Resulting policy:
```text
/var/log/dell-pc6248.log {
    daily
    su root syslog
    rotate 30
    maxsize 10M
    missingok
    notifempty
    compress
    delaycompress
    create 0640 syslog adm
    postrotate
        /usr/bin/systemctl kill -s HUP rsyslog.service
    endscript
}
```
The forced rotation created an archive and writable current file. A further port test confirmed collection continued. At 17:58 UTC, rsyslog validated, eight existing services were active, rsyslog and logrotate.timer were enabled, both switch targets were up, and both management addresses responded to three pings. Cisco's file was about 596 KB; Dell's current file about 2.9 KB and archive 2.3 KB. Thirty archives are configured; elapsed 30-day retention was not tested.

## 05 — Add the log backend without disturbing metrics
The next chapter moved from files to searchable logs. The preflight showed an AMD64 Ubuntu host with about 5.6 GiB available RAM, 1.7 TB available disk and Grafana 13.2.4. The Grafana package repository was already available and required ports were free. Simulate package installation first, then install Loki and Alloy. The package versions recorded were Loki 3.7.11 and Alloy 1.22.1.
```bash
free -h
df -h / /var
dpkg --print-architecture
sudo ss -tulnp | grep -E ':(3100|9096|12345)\b' || true
apt-cache policy loki alloy
sudo apt-get -s install --no-install-recommends loki alloy
sudo systemctl mask loki alloy
sudo apt-get install -y --no-install-recommends loki alloy
sudo systemctl stop loki
sudo systemctl disable loki
sudo cp -a /etc/loki/config.yml "/etc/loki/config.yml.bak-$(date +%Y%m%d-%H%M%S)"
sudo install -d -o loki -g nogroup -m 0700 /var/lib/loki
```
The installation succeeded despite a trailing SH: command not found from an extra heredoc terminator. The Loki installer unmasked the service; stop it while replacing the configuration. The following effective configuration establishes a single local instance, filesystem/TSDB storage, WAL, 30-day retention target and loopback-only listeners.
```yaml
auth_enabled: false
server:
  http_listen_address: 127.0.0.1
  http_listen_port: 3100
  grpc_listen_address: 127.0.0.1
  grpc_listen_port: 9096
common:
  instance_addr: 127.0.0.1
  path_prefix: /var/lib/loki
  storage:
    filesystem:
      chunks_directory: /var/lib/loki/chunks
      rules_directory: /var/lib/loki/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory
schema_config:
  configs:
    - from: 2024-01-01
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h
ingester:
  wal:
    enabled: true
    dir: /var/lib/loki/wal
compactor:
  working_directory: /var/lib/loki/compactor
  compaction_interval: 10m
  retention_enabled: true
  retention_delete_delay: 2h
  retention_delete_worker_count: 10
  delete_request_store: filesystem
limits_config:
  retention_period: 720h
memberlist:
  bind_addr:
    - 127.0.0.1
  advertise_addr: 127.0.0.1
analytics:
  reporting_enabled: false
```
Save as /etc/loki/config.yml with root ownership, validate with the service user, start only on success. Loki was confirmed ready and enabled. Loopback binding is important because this single-node lab config has authentication disabled; do not expose it on a network.
```bash
sudo chown root:root /etc/loki/config.yml
sudo chmod 644 /etc/loki/config.yml
sudo -u loki /usr/bin/loki -config.file=/etc/loki/config.yml -verify-config=true
sudo systemctl start loki
curl -fsS http://127.0.0.1:3100/ready
sudo journalctl -u loki -n 30 --no-pager
sudo systemctl enable loki
```

## 06 — Connect the files and debug the Alloy service
Alloy reads only the two active files and forwards them to Loki; the source timestamp parser preserves RFC3339Nano timestamps where possible. A persistent storage path maintains file-reading offsets. Historical compressed files were intentionally not replayed.
```hcl
logging {
  level = "info"
}
loki.source.file "network_switches" {
  targets = [
    {
      "__path__" = "/var/log/cisco-sw1.log",
      "job" = "switch-syslog",
      "vendor" = "cisco",
      "device" = "cisco-sg220",
      "instance" = "192.0.2.2",
    },
    {
      "__path__" = "/var/log/dell-pc6248.log",
      "job" = "switch-syslog",
      "vendor" = "dell",
      "device" = "dell-pc6248",
      "instance" = "192.0.2.3",
    },
  ]
  tail_from_end = false
  forward_to = [loki.process.switch_logs.receiver]
}
loki.process "switch_logs" {
  stage.regex {
    expression = "^(?P<timestamp>\\S+)"
  }
  stage.timestamp {
    source = "timestamp"
    format = "RFC3339Nano"
    action_on_failure = "skip"
  }
  forward_to = [loki.write.local.receiver]
}
loki.write "local" {
  endpoint {
    url = "http://127.0.0.1:3100/loki/api/v1/push"
  }
}
```
The config was written to /etc/alloy/config.alloy. Since both files were 0640 syslog:adm, grant Alloy supplementary adm membership instead of world-read permissions. Membership also enables reading other adm logs, so the file-target configuration limits what is collected. An initial systemd drop-in split ExecStart incorrectly, resulting in Missing '=', ignoring line and Error: accepts 1 arg(s), received 0. The fix was to use one complete ExecStart line (with the default reset first).
```bash
sudo install -d -m 0755 /etc/systemd/system/alloy.service.d
sudo tee /etc/systemd/system/alloy.service.d/10-homelab.conf >/dev/null <<'UNIT'
[Service]
SupplementaryGroups=adm
ExecStart=
ExecStart=/usr/bin/alloy run --server.http.listen-addr=127.0.0.1:12345 --storage.path=/var/lib/alloy/data --disable-reporting /etc/alloy/config.alloy
UNIT
sudo systemctl unmask alloy
sudo systemctl daemon-reload
sudo systemctl reset-failed alloy
sudo -u alloy -g adm test -r /var/log/cisco-sw1.log
sudo -u alloy -g adm test -r /var/log/dell-pc6248.log
sudo -u alloy /usr/bin/alloy validate /etc/alloy/config.alloy
sudo systemctl enable --now alloy
sudo systemctl restart alloy
systemctl is-active loki alloy
systemctl is-enabled loki alloy
sudo journalctl -u alloy -n 30 --no-pager
sudo ss -tulnp | grep -E ':(3100|9096|12345)\b'
curl -fsS http://127.0.0.1:3100/loki/api/v1/labels | python3 -m json.tool
curl -fsS http://127.0.0.1:3100/loki/api/v1/label/device/values | python3 -m json.tool
curl -fsSG http://127.0.0.1:3100/loki/api/v1/query --data-urlencode 'query=sum by (device) (count_over_time({job="switch-syslog"}[24h]))' | python3 -m json.tool
```
Both services were active and enabled; the device label values showed both switches. The API confirmed logs were indexed. That separated file collection, backend readiness and queryability into independently testable checkpoints.

## 07 — Give the logs an operations console
In Grafana: Connections > Data sources > Add new data source > Loki. Set name loki, URL http://127.0.0.1:3100, no additional authentication for loopback, leave existing default data source unchanged, then Save & test. Go to Explore > select loki > Code > Last 24 hours > Run query. Start broad, then narrow by device and event:
```logql
{job="switch-syslog"}
{job="switch-syslog", device="cisco-sg220"}
{job="switch-syslog", device="dell-pc6248"}
{job="switch-syslog", device="dell-pc6248"} |= "Link Down"
{job="switch-syslog", device="dell-pc6248"} |= "Link Up"
{job="switch-syslog", device="dell-pc6248"} |= "RADIUS"
{job="switch-syslog", device="dell-pc6248"} |= "Spanning Tree"
{job="switch-syslog", device="cisco-sg220"} |= "Fan status changed"
```
The data-source test passed. Both devices appeared in Explore; historical and live events were searchable. The filters demonstrated the difference between a physical port, VLAN state, authentication messages and control-plane events.
### Connect the data source and interrogate the streams
![Loki data source setup in Grafana.](images/Part_02/E155.png)

**E155 — Loki data source setup in Grafana.** This places log storage behind the visualization layer without replacing the existing metric source.

![Save & test confirms successful connection to Loki.](images/Part_02/E156.png)

**E156 — Save & test confirms successful connection to Loki.** The successful data-source check proves connectivity before any dashboard queries are attempted.
The connection test is a prerequisite, not proof that a specific switch has data. Explore queries verify that Loki actually holds the sources and present time-based results.
![Explore: initial switch syslog query.](images/Part_02/E157.png)

**E157 — Explore: initial switch syslog query.** A minimal selector tests the stream and labels before more specific filters.

![Explore: query results from saved switch logs.](images/Part_02/E158.png)

**E158 — Explore: query results from saved switch logs.** Visible matching lines show that indexed log entries are queryable.

![Log-volume graph and device-specific results.](images/Part_02/E159.png)

**E159 — Log-volume graph and device-specific results.** Volume and device-specific records give an operator a baseline for investigation.

![Filtered Cisco event view.](images/Part_02/E160.png)

**E160 — Filtered Cisco event view.** Filtering isolates one vendor and reduces unrelated noise.

![Dell-specific result set.](images/Part_02/E161.png)

**E161 — Dell-specific result set.** The Dell stream is now independently searchable, which confirms separation by labels.
The incident queries narrow the raw stream to link transitions, RADIUS messages and spanning-tree state changes, without recreating the earlier authentication lab.
![Dell link event filter and expanded result.](images/Part_02/E162.png)

**E162 — Dell link event filter and expanded result.** A filtered physical-link event can be examined without scanning all messages.

![Link-up event and metadata.](images/Part_02/E163.png)

**E163 — Link-up event and metadata.** The returned link-up event provides the recovery counterpart to a link-down event.

![RADIUS event filter.](images/Part_02/E164.png)

**E164 — RADIUS event filter.** Existing authentication messages can be correlated without rebuilding the earlier AAA lab.

![Spanning-tree query results.](images/Part_02/E165.png)

**E165 — Spanning-tree query results.** STP events add control-plane context to link events.
Next, import the generated 16-panel dashboard. Dashboards > New > Import > upload dashboard JSON > select loki > Import > choose Last 24 hours and 1m refresh. The original JSON was linked during the conversation; this documentation package contains a reconstructed equivalent template rather than claiming byte-for-byte identity.
The panels: total switch logs, Cisco SG220 logs, Dell PC6248 logs, Cisco fan not-operational reports; log rate by switch and Cisco fan warning rate; Dell link down, link up, 802.1X authorization, RADIUS, VLAN and spanning-tree events; Cisco fan status; Dell configuration/clock events; Dell recent syslog and multivendor recent syslog. All 16 rendered with real data. The dashboard retained the existing SNMP visualizations separately.
![Import dashboard and select existing Loki data source.](images/Part_02/E166.png)

**E166 — Import dashboard and select existing Loki data source.** Binding the dashboard to the existing Loki source makes its panels operational.
The imported dashboard turns the exploratory queries into a durable monitoring view. The aggregate statistics and event panels must display live data before accepting the import as successful.
![Dashboard overview with cross-vendor trends and event panels.](images/Part_02/E167.png)

**E167 — Dashboard overview with cross-vendor trends and event panels.** Combined statistics and graphs show that both vendors are indexed in one console.

![Remaining dashboard panels: authentication, system and recent logs.](images/Part_02/E168.png)

**E168 — Remaining dashboard panels: authentication, system and recent logs.** Specialized event panels retain diagnostic context for troubleshooting.
Inspect representative historical and live queries from the dashboard's data source, rather than relying only on the imported panel layout.
![Filtered historical event investigation in Explore.](images/Part_03/E169.png)

**E169 — Filtered historical event investigation in Explore.** Historical queries allow the operator to trace events after they occur.

![Live/filtered log investigation before further physical tests.](images/Part_03/E170.png)

**E170 — Live/filtered log investigation before further physical tests.** An event investigation can also be monitored as new messages arrive.

## 08 — Prove physical events show up across vendors
The dashboard had about 7K Cisco logs and initially 35, later 44 Dell logs; about 4K Cisco fan-not-operational reports. This was an operational signal, not a count of unique failed fans. Dell's flap on port 1/0/7 was visible with VLAN 30 and STP; one screenshot shows 12:49:56 EST link down, 12:50:01 link up and 12:50:23 forwarding. A later test at 14:25:36 EST down, 14:28:22 up and 14:28:44 forwarding was also recorded.
![Dashboard statistics and comparative log-rate charts.](images/Part_03/E171.png)

**E171 — Dashboard statistics and comparative log-rate charts.** The aggregate view provides a workload baseline before alert testing.

![Dell link and authorization event details.](images/Part_03/E172.png)

**E172 — Dell link and authorization event details.** Structured event panels reveal links and authorization changes independently.
Notice that the high Cisco log volume is driven by repeated fan warnings, whereas the Dell stream primarily records distinct network events. This explains the apparent difference in activity between vendors.
![Cisco fan warnings and Dell configuration/clock messages.](images/Part_03/E173.png)

**E173 — Cisco fan warnings and Dell configuration/clock messages.** Fan-state flapping is visible without enabling an email rule for it.

![Recent combined multivendor syslog.](images/Part_03/E174.png)

**E174 — Recent combined multivendor syslog.** A combined chronological view enables comparison between vendors.
The following captures compare live investigation with the dashboard's device-specific event views. The same log records can be traced through multiple visualizations.
![Live/Explore event inspection.](images/Part_03/E175.png)

**E175 — Live/Explore event inspection.** Explore narrows attention to matching log lines during tests.

![Dashboard view of related switch events.](images/Part_03/E176.png)

**E176 — Dashboard view of related switch events.** The dashboard relates the targeted events to the broader network timeline.

![Detailed event panels following physical tests.](images/Part_03/E177.png)

**E177 — Detailed event panels following physical tests.** These panels demonstrate that the investigation remains accessible after the test.

![Dashboard later shows 44 Dell messages and about 4K Cisco fan warning reports.](images/Part_03/E178.png)

**E178 — Dashboard later shows 44 Dell messages and about 4K Cisco fan warning reports.** The large discrepancy in log counts motivates excluding repetitive fan noise from link alerts.
Cisco was flooding the log with repeated fan state changes. In Explore use the negative filter; before the cable test, No logs found was normal because the filter excluded the only recent messages.
```logql
{job="switch-syslog", device="cisco-sg220"} != "Fan status changed"
```
Switch to Live. With a non-uplink Proxmox cable on GigabitEthernet3, the captured 14:35:39 EST link-down and STP Disabled entries arrived live. A brief move to port 5 produced link-up at 14:38:10, then link-down at 14:38:23. Return to port 3 at 14:38:28; STP moved Blocking, Learning at 14:38:48, then Forwarding at 14:38:49. At the same time the Dell logged a spanning-tree topology change. This linked an actual physical action to two vendor-specific logs. No device shutdown was required to demonstrate it.
![No matches after excluding Cisco fan-status messages before the cable test.](images/Part_03/E179.png)

**E179 — No matches after excluding Cisco fan-status messages before the cable test.** Before unplugging, no non-fan matching Cisco event is expected in the selected range.

![No logs with the negative filter; expected prior to a new event.](images/Part_03/E180.png)

**E180 — No logs with the negative filter; expected prior to a new event.** An empty filtered view is not itself evidence of failed ingestion.

![Live query starts and waits for new messages.](images/Part_03/E181.png)

**E181 — Live query starts and waits for new messages.** Live mode is armed to capture the next real event.
The negative filter removes fan noise, so an idle live view is normal. After a controlled cable change the first new link-down record appears; the other connected switch ports continue to function.
![Cisco GigabitEthernet3 link down and STP Disabled appear live.](images/Part_03/E182.png)

**E182 — Cisco GigabitEthernet3 link down and STP Disabled appear live.** The controlled removal creates matching physical and STP messages.

![Dashboard confirms Cisco physical link-down alongside fan messages.](images/Part_03/E183.png)

**E183 — Dashboard confirms Cisco physical link-down alongside fan messages.** The event is also visible in the shared operations dashboard.
On restoring the cable, the switch reports link-up followed by STP transitions. A Dell topology-change event provides cross-vendor evidence that the experiment affected the switched network, not just a dashboard counter.
![Reconnection and STP Blocking, Learning and Forwarding entries.](images/Part_03/E184.png)

**E184 — Reconnection and STP Blocking, Learning and Forwarding entries.** Reconnection progresses through link-up and spanning-tree transitions.

![Cisco forwarding and simultaneous Dell topology-change confirmation.](images/Part_03/E185.png)

**E185 — Cisco forwarding and simultaneous Dell topology-change confirmation.** The forwarding transition and Dell topology change provide cross-vendor corroboration.
Regression checkpoint: at about 19:18 UTC, ten services were active and four relevant services enabled, Loki ready and config validated; approximately 5.3 GiB available of 7.6 GiB RAM, Loki storage 336 KB and Alloy 100 KB. Both switches answered three pings. The prior monitoring and AAA services were left in place.

## 09 — Turn a dashboard into an automated notification system
The final test item was originally Not yet tested: automated alert notifications. The initial Grafana SMTP config was commented out, service active and no local SMTP listener. Gmail with a dedicated Google app password was chosen, rather than installing a mail server. Configure Google account 2-Step Verification then create a dedicated app password; never expose it in a terminal screenshot, repository or document. Credential values and actual email address are removed in both deliverables.
```bash
sudo awk '/^\[smtp\]/{show=1;print;next} /^\[/{show=0} show && /^[; ]*(enabled|host|skip_verify|startTLS_policy)[ ]*=/{print}' /etc/grafana/grafana.ini
systemctl is-active grafana-server
sudo ss -lntp | grep -E ':(25|465|587)\b' || true
sudo cp -a /etc/grafana/grafana.ini "/etc/grafana/grafana.ini.bak-$(date +%Y%m%d-%H%M%S)"
sudo install -o root -g grafana -m 0640 /dev/null /etc/grafana/smtp-password
read -rsp 'Dedicated app credential: ' SMTP_PASS; echo
printf '%s' "${SMTP_PASS// /}" | sudo tee /etc/grafana/smtp-password >/dev/null
unset SMTP_PASS
sudo nano /etc/grafana/grafana.ini
```
Search for [smtp] (Ctrl+W). Set the following fields, save (Ctrl+O, Enter), exit (Ctrl+X). The file provider references a protected credential file, not a secret stored in the document. TLS verification stays enabled.
```ini
[smtp]
enabled = true
host = smtp.gmail.com:587
user = <GMAIL_ACCOUNT>
password = $__file{/etc/grafana/smtp-password}
skip_verify = false
from_address = <GMAIL_ACCOUNT>
from_name = Homelab Network Operations
startTLS_policy = MandatoryStartTLS
```
```bash
sudo systemctl restart grafana-server
systemctl is-active grafana-server
sudo journalctl -u grafana-server -n 30 --no-pager
```
Grafana > Alerting > Notification configuration > Contact points > New contact point. Name Homelab Network Alerts, integration Email, recipient the intended Gmail account. Test > Predefined > Send test notification. Gmail received [FIRING:1] TestAlert Grafana. Save contact point. The contact point was marked Unused until linked to a real rule; the original empty policy was not an email integration.
![Test email contact-point dialog.](images/Part_03/E186.png)

**E186 — Test email contact-point dialog.** The predefined contact test checks only delivery, not the event rule.
The manually initiated contact-point test verifies that Grafana can deliver an email using its configured SMTP service before connecting the destination to real monitoring rules.
![Gmail received the Grafana predefined TestAlert (cropped to email body).](images/Part_03/E187.png)

**E187 — Gmail received the Grafana predefined TestAlert (cropped to email body).** Receipt confirms that the configured SMTP path reaches the inbox.
The contact point is then saved. Its initial Unused status is expected until a rule explicitly selects it; no automatic event notification has been proven yet.
![Configured Email integration before saving (recipient hidden).](images/Part_03/E188.png)

**E188 — Configured Email integration before saving (recipient hidden).** The contact is configured before it is assigned to a rule.

![Saved contact point, not yet associated with a real alert.](images/Part_03/E189.png)

**E189 — Saved contact point, not yet associated with a real alert.** Unused means no alert has yet selected the contact point.

## 10 — Cisco alert: a real incident, not a synthetic test
Alerting > Alert rules > New alert rule > Grafana-managed. Name Cisco SG220 - Physical Link Down; select Loki, Code mode, query A instant. Choose Threshold C, input A, Is above 0, then mark C as alert condition. The count uses a three-minute sliding window, with a zero fallback for no matching logs.
```logql
sum(count_over_time({job="switch-syslog", device="cisco-sg220"} |= "link down" [3m])) or vector(0)
```
Folder Network Infrastructure; create/select evaluation group Switch Syslog Alerts, evaluate every 30s, pending period 0s, keep firing for 0s. Labels: category=network, device=cisco-sg220, instance=192.0.2.2, severity=warning. Select Homelab Network Alerts directly as contact point. Add summary Cisco SG220 - Physical Link Down Detected. Description: a physical link-down event was detected within three minutes; investigate Ethernet interface, cable, endpoint and STP on the dashboard. Preview and save.
![Creating a Loki-based alert query and threshold.](images/Part_03/E190.png)

**E190 — Creating a Loki-based alert query and threshold.** A count over a short lookback turns log events into numeric alert data.

![Preview threshold and query definition.](images/Part_03/E191.png)

**E191 — Preview threshold and query definition.** The preview checks the condition before the rule is enabled.
The query and threshold are configured before any cable is disturbed. Then assign the evaluation group, labels, routing and contact point, and save the rule.
![Folder and labels configuration section.](images/Part_03/E192.png)

**E192 — Folder and labels configuration section.** The rule is organized within the infrastructure folder.

![Cisco alert metadata and labeling dialog (identifiers redacted).](images/Part_04/E193.png)

**E193 — Cisco alert metadata and labeling dialog (identifiers redacted).** Labels distinguish the device and warning classification without using secret values.

![Cisco rule evaluation and notification configuration.](images/Part_04/E194.png)

**E194 — Cisco rule evaluation and notification configuration.** The evaluation interval and selected contact control how the event is handled.

![Saved Cisco rule before physical failure.](images/Part_04/E195.png)

**E195 — Saved Cisco rule before physical failure.** The saved rule is ready for a controlled physical test.
### Incident A: controlled physical disconnection, alert, and recovery
**A1. Baseline and controlled cable removal.** The blue Ethernet connector is visible in the Cisco front panel baseline. The next camera view shows it absent while the other connected link indicators remain lit. The laptop photograph adds endpoint context: this was an actual physical test, not merely a test notification. The owner's transcript identifies GigabitEthernet3 as the Proxmox connection. Camera frames do not prove the minute of the event or the exact remote endpoint by themselves.
![Cisco incident baseline: blue Ethernet cable seated.](images/Part_01/C08.png)

**C08 — Cisco incident baseline: blue Ethernet cable seated.** Establishes the connection before removal; matching link-down logs identify the tested interface.

![Cisco cable removed: blue connector no longer seated.](images/Part_01/C09.png)

**C09 — Cisco cable removed: blue connector no longer seated.** Other port LEDs remain active, supporting a controlled single-link event rather than a switch power outage.

![Physical endpoint context: laptop and cabling; screen concealed.](images/Part_01/C10.png)

**C10 — Physical endpoint context: laptop and cabling; screen concealed.** This image identifies the real-device setting, not the exact interface state; log records supply the event timing.

**A2. Detection and delivery.** At 15:07:18 EST, GigabitEthernet3 went down. The syslog record identifies the interface and link-down; STP reports Disabled. Grafana history recorded Alerting at 15:07:40, 22 seconds after the event. The query result A=1 and threshold C=1 established that the incident rule, rather than the predefined test button, caused the alert.
![Dashboard log evidence: Cisco port link down and STP Disabled.](images/Part_04/E199.png)

**E199 — Dashboard log evidence: Cisco port link down and STP Disabled.** The timestamped switch log independently identifies the link-down and disabled STP state.

![Cisco alert history records firing.](images/Part_04/E198.png)

**E198 — Cisco alert history records firing.** The recorded state transition ties the trigger to the actual event.
The real Gmail [FIRING:1] email confirms notification delivery. It included the alert identity, description, labels and values. The reported delivery observation was about 30 seconds; the screenshots establish that a physical event was automatically delivered to Gmail.
![Actual Cisco physical-link firing email in Gmail.](images/Part_04/E196.png)

**E196 — Actual Cisco physical-link firing email in Gmail.** This is the actual incident email, independent of the synthetic TestAlert.

![Cisco firing email values and labels (account details hidden).](images/Part_04/E197.png)

**E197 — Cisco firing email values and labels (account details hidden).** A=1 and C=1 verify the queried count and threshold outcome.

**A3. Restore the connection and close the incident.** The three return-state camera views show the blue connector seated again, green indicators around the connected ports, and multiple viewing angles of the intact connection. They document the operator's physical restoration step, not forwarding state on their own.
![Cisco restoration: blue connector reinserted.](images/Part_01/C11.png)

**C11 — Cisco restoration: blue connector reinserted.** Shows the physical action used to restore connectivity; compare the subsequent link-up log.

![Cisco restored connection from a closer angle.](images/Part_01/C12.png)

**C12 — Cisco restored connection from a closer angle.** Green port indicators are visible at the seated blue connector; protocol readiness is independently established by STP logs.

![Cisco restored panel with illuminated system and port LEDs.](images/Part_01/C13.png)

**C13 — Cisco restored panel with illuminated system and port LEDs.** A final physical view confirms the returned cable; the resolved email below confirms rule recovery.
The timestamped record shows cable restoration at 15:10:36 EST, with forwarding at 15:10:57. The alert count dropped to zero as the three-minute event window expired. Grafana returned to Normal at 15:10:40. Notice that this state change preceded the final forwarding log: the rule is event-window based, so Normal does not independently prove a port is up. The physical link-up and STP evidence complete the restoration proof.
![Cisco port link up followed by Learning and Forwarding.](images/Part_04/E202.png)

**E202 — Cisco port link up followed by Learning and Forwarding.** The link-up and forwarding entries supply independent restoration proof.

![Cisco alert query graph returns to zero as event ages out.](images/Part_04/E200.png)

**E200 — Cisco alert query graph returns to zero as event ages out.** The graph falls to zero when the matching event leaves the three-minute window.

![Cisco instance returns to Normal.](images/Part_04/E201.png)

**E201 — Cisco instance returns to Normal.** Normal confirms rule recovery, not necessarily physical connectivity on its own.
Gmail later received the Cisco [RESOLVED] email with A=0, C=0. That screenshot was captured during the subsequent Dell test but is placed here alongside the Cisco incident it resolves. The complete evidence chain is physical unplug -> link-down log -> firing state -> delivered email -> physical replug -> link-up and forwarding -> Normal state and resolved email.
![Cisco physical-link resolved Gmail email.](images/Part_04/E208.png)

**E208 — Cisco physical-link resolved Gmail email.** The resolved notification establishes successful delivery for the Cisco recovery state.

## 11 — Dell alert: one more troubleshooting plot twist
Create a second rule named Dell PC6248 - Physical Link Down with the same folder, group, interval, pending/keep-firing configuration, Threshold C and Gmail contact point. The regex matches physical unit/slot/port formats (such as 1/0/7) but excludes VLAN link-down lines, avoiding duplicate alerts from a single unplug.
```logql
sum(count_over_time({job="switch-syslog", device="dell-pc6248"} |~ "Link Down: [0-9]+/[0-9]+/[0-9]+" [3m])) or vector(0)
```
The first attempt accidentally selected Prometheus rather than Loki; the LogQL pipe caused the parser error unexpected character: '|'. There was also a duplicate severity key where network overwrote warning. Edit rule: select Loki as source, correct labels to category=network, device=dell-pc6248, instance=192.0.2.3, severity=warning; Preview; save. The prior data-source error cleared, and the rule returned to Normal. The resolved DatasourceError email is separate from physical-link resolution.
![Dell rule labels initially contain a duplicate severity key.](images/Part_04/E203.png)

**E203 — Dell rule labels initially contain a duplicate severity key.** The duplicate key would overwrite the intended warning classification.

![Wrong data source selected: Prometheus cannot parse LogQL.](images/Part_04/E204.png)

**E204 — Wrong data source selected: Prometheus cannot parse LogQL.** The query failed because the wrong engine was selected, not because no event existed.
The failure is a valuable diagnostic example: the rule was structurally reasonable, but the wrong query engine caused the parse error. The corrected rule points to Loki and returns to Normal on its next valid evaluation.
![Corrected Loki source; prior evaluation error still visible.](images/Part_04/E205.png)

**E205 — Corrected Loki source; prior evaluation error still visible.** The corrected data source is visible while the former evaluation error persists briefly.

![Next valid evaluation: Dell rule Normal.](images/Part_04/E206.png)

**E206 — Next valid evaluation: Dell rule Normal.** A subsequent valid evaluation removes the error and establishes a healthy baseline.
### Incident B: reproduce the workflow on the Dell switch
**B1. Baseline and unplug.** The Dell baseline shows the yellow access-port connector installed near the other active connectors; the next camera view shows that connector absent with the remaining cables still seated. Port 1/0/7 is identified by the lab transcript and log, not guessed from the photograph's scale or angle.
![Dell incident baseline: yellow access cable connected.](images/Part_01/C14.png)

**C14 — Dell incident baseline: yellow access cable connected.** Baseline for the email-triggering incident; exact event timing comes from syslog, not image metadata.

![Dell yellow access connector removed.](images/Part_01/C15.png)

**C15 — Dell yellow access connector removed.** The other cables remain seated; the following log confirms the tested physical port went down.
At 15:21:27 EST, Fedora was disconnected from Dell port 1/0/7. The dashboard showed Link Down: 1/0/7 alongside VLAN 30 down, STP Blocking and authorization state changes. The alert instance started around 15:21:40, with history alerting at 15:21:45. The count was 1, not 2, proving the port regex excluded the VLAN event.
![Dell port 1/0/7 link-down, VLAN and authorization event evidence.](images/Part_04/E207.png)

**E207 — Dell port 1/0/7 link-down, VLAN and authorization event evidence.** The physical event and VLAN/authorization messages are separate records caused by the test.

![Dell rule instance in Firing state.](images/Part_04/E210.png)

**E210 — Dell rule instance in Firing state.** The active instance confirms rule execution on the Dell event.

![Dell alert history including prior query error and successful firing.](images/Part_04/E211.png)

**E211 — Dell alert history including prior query error and successful firing.** History preserves both the earlier configuration error and subsequent successful firing.

![Dell count rises to 1 and threshold is firing.](images/Part_04/E212.png)

**E212 — Dell count rises to 1 and threshold is firing.** The result of one verifies that VLAN down messages were not double-counted.

**B2. Email evidence.** Gmail received the actual Dell physical-link firing notification; the recorded delay was 35 seconds from observation to delivery. Another email was labeled [RESOLVED] DatasourceError, from the earlier misconfigured data source. That email must not be mistaken for a physical-link recovery notification.
![Dell physical-link firing Gmail email.](images/Part_04/E209.png)

**E209 — Dell physical-link firing Gmail email.** The second vendor independently generates a real incident email.

![Separate resolved DatasourceError email, not physical-link recovery.](images/Part_04/E213.png)

**E213 — Separate resolved DatasourceError email, not physical-link recovery.** This resolves the earlier query-engine error only; it is not evidence of Dell link recovery.

**B3. Reconnect and prove recovery.** The final Dell camera image shows the yellow connector back in place. At 15:23:23 EST the switch logged link-up; spanning-tree forwarding and VLAN up followed at 15:23:45. Observed port restoration and status Normal/count zero establish physical and monitoring recovery. A Dell-specific physical-link [RESOLVED] email is not present in the supplied screenshot archives, so its delivery cannot be asserted as verified. The Cisco resolved message is independently confirmed.
![Dell access cable reinserted.](images/Part_01/C16.png)

**C16 — Dell access cable reinserted.** Physical restoration is corroborated by the subsequent link-up, authorization, STP forwarding and normal alert state.
![Dell port link up, authorization and STP forwarding.](images/Part_04/E214.png)

**E214 — Dell port link up, authorization and STP forwarding.** Link-up, authorization and forwarding corroborate physical restoration.

![Dell rule Normal and count back to zero.](images/Part_04/E215.png)

**E215 — Dell rule Normal and count back to zero.** The count returns to zero; no Dell physical-link resolved inbox capture was provided.

## 12 — Final visual confirmation from both switch GUIs
The T480 was on the IT VLAN 198.51.100.50, not the switch management subnet. The purpose was temporary read-only GUI access to collect evidence, not to expose administrative services publicly. HTTPS/old TLS negotiation and a 404 led to a failed approach involving an attempted local proxy port (another web service already listening) and stunnel4 (not installed). No new proxy installation was necessary. Prior successful approach was recovered from the conversation: use an authenticated Ubuntu jump for Cisco HTTP and Dell's reachable IT SVI. The old Dell supports legacy SSH negotiation; do not make legacy settings global.
The operator used an authenticated management jump and temporary local web access to retrieve evidence from the legacy switch interfaces. The publication copy intentionally omits operational access commands, exact private routes, jump configuration and legacy negotiation parameters. A public-safe approach is to use an authorized management network, a loopback-bound tunnel where appropriate, and supported secure protocols; remove any temporary access after capture.
The Cisco GUI was accessed via a loopback-only forwarded browser endpoint; Dell via the IT SVI after temporarily enabling HTTP. These old web interfaces use HTTP in the described workaround. Only use an isolated trusted lab, do not forward the ports on a router, and disable temporary access after capture if originally disabled. The record contains the save/restore instructions, but no execution output proving both configurations were saved, temporary HTTP reverted, or physical shutdown occurred.
Dell GUI: System > Device Information; System > General > System Resources; System > SNMP > Global Parameters, View Table, Access Table, User Security Model, User Security Model Table (contextual proof only; earlier SNMP configuration not repeated); System > Logs > Global Settings; System > Logs > Remote Log Server Settings > Remote Log Servers Table; System > Logs > Buffer Log; Switching > Ports > Port Configuration Table. Captured device front panel, resource utilization, remote log configuration, buffer and port state. Sensitive SNMP/account fields are cropped.
### Dell verification: identify equipment, inspect resources, confirm event destination
![Dell device-information GUI and front-panel link visualization.](images/Part_04/E216.png)

**E216 — Dell device-information GUI and front-panel link visualization.** The device UI supplies independent hardware and operating-state context.

![Dell CPU/resource task table.](images/Part_05/E217.png)

**E217 — Dell CPU/resource task table.** Resource information establishes a time-of-capture operational snapshot.
The two System Resources export pages preserve the task utilization evidence. Their own values document the switch at capture time, not a long-term performance guarantee.
![Dell exported System Resources report, page 01.](images/Part_01/D-asset-01.png)

**D-asset-01 — Dell exported System Resources report, page 01.** The resource report preserves a hardware snapshot; it does not establish sustained utilization or component health.

![Dell exported System Resources report, page 02.](images/Part_01/D-asset-02.png)

**D-asset-02 — Dell exported System Resources report, page 02.** The resource report preserves a hardware snapshot; it does not establish sustained utilization or component health.
The SNMP page titles are contextual verification only. They demonstrate successful access to the device UI while keeping the previously documented SNMP and authentication setup out of this lab.
![Dell SNMP global parameters page title (earlier lab; values withheld).](images/Part_05/E218.png)

**E218 — Dell SNMP global parameters page title (earlier lab; values withheld).** This page confirms GUI access; it does not duplicate the earlier SNMP configuration lab.

![Dell SNMP view table page title (earlier lab; values withheld).](images/Part_05/E219.png)

**E219 — Dell SNMP view table page title (earlier lab; values withheld).** View settings belong to prior management work; sensitive values are withheld.

![Dell SNMP access table page title (earlier lab; values withheld).](images/Part_05/E220.png)

**E220 — Dell SNMP access table page title (earlier lab; values withheld).** Access policy is contextual only; security-specific values are withheld.

![Dell SNMP user security model page title (earlier lab; values withheld).](images/Part_05/E221.png)

**E221 — Dell SNMP user security model page title (earlier lab; values withheld).** This page documents navigability, not a new SNMP identity setup.

![Dell SNMP user security table page title (earlier lab; values withheld).](images/Part_05/E222.png)

**E222 — Dell SNMP user security table page title (earlier lab; values withheld).** The user security table is intentionally restricted to non-sensitive context.
The remote-log controls and server table validate the management-plane setup used by the collector; the printed Buffer Log below is the switch-side counterpart of the centrally indexed records.
![Dell global logging settings.](images/Part_05/E223.png)

**E223 — Dell global logging settings.** Global logging settings show the switch-side source of the collector workflow.

![Dell remote log-server table.](images/Part_05/E224.png)

**E224 — Dell remote log-server table.** Remote log-server settings connect the switch-side evidence to centralized collection.
### Dell local-buffer cross-check
The eight exported log pages preserve the actual on-switch event history. Historical entries provide context; the dated December 22 entries can be correlated with the experiment. The report remains page-by-page so no evidence is lost, but the captions explain what each page contributes rather than treating it as an unlabelled appendix.
![Dell exported Buffer Log, page 01. Includes historical entries outside the controlled test; not every line belongs to Lab 10.](images/Part_01/D-syslog-01.png)

**D-syslog-01 — Dell exported Buffer Log, page 01. Includes historical entries outside the controlled test; not every line belongs to Lab 10.** The local buffer page is retained for event correlation and historical context. Only matching dated events establish the controlled test.

![Dell exported Buffer Log, page 02. Includes historical entries outside the controlled test; not every line belongs to Lab 10.](images/Part_01/D-syslog-02.png)

**D-syslog-02 — Dell exported Buffer Log, page 02. Includes historical entries outside the controlled test; not every line belongs to Lab 10.** The local buffer page is retained for event correlation and historical context. Only matching dated events establish the controlled test.

![Dell exported Buffer Log, page 03. Includes historical entries outside the controlled test; not every line belongs to Lab 10.](images/Part_01/D-syslog-03.png)

**D-syslog-03 — Dell exported Buffer Log, page 03. Includes historical entries outside the controlled test; not every line belongs to Lab 10.** The local buffer page is retained for event correlation and historical context. Only matching dated events establish the controlled test.

![Dell exported Buffer Log, page 04. Includes historical entries outside the controlled test; not every line belongs to Lab 10.](images/Part_01/D-syslog-04.png)

**D-syslog-04 — Dell exported Buffer Log, page 04. Includes historical entries outside the controlled test; not every line belongs to Lab 10.** The local buffer page is retained for event correlation and historical context. Only matching dated events establish the controlled test.

![Dell exported Buffer Log, page 05. Includes historical entries outside the controlled test; not every line belongs to Lab 10.](images/Part_02/D-syslog-05.png)

**D-syslog-05 — Dell exported Buffer Log, page 05. Includes historical entries outside the controlled test; not every line belongs to Lab 10.** The local buffer page is retained for event correlation and historical context. Only matching dated events establish the controlled test.

![Dell exported Buffer Log, page 06. Includes historical entries outside the controlled test; not every line belongs to Lab 10.](images/Part_02/D-syslog-06.png)

**D-syslog-06 — Dell exported Buffer Log, page 06. Includes historical entries outside the controlled test; not every line belongs to Lab 10.** The local buffer page is retained for event correlation and historical context. Only matching dated events establish the controlled test.

![Dell exported Buffer Log, page 07. Includes historical entries outside the controlled test; not every line belongs to Lab 10.](images/Part_02/D-syslog-07.png)

**D-syslog-07 — Dell exported Buffer Log, page 07. Includes historical entries outside the controlled test; not every line belongs to Lab 10.** The local buffer page is retained for event correlation and historical context. Only matching dated events establish the controlled test.

![Dell exported Buffer Log, page 08. Includes historical entries outside the controlled test; not every line belongs to Lab 10.](images/Part_02/D-syslog-08.png)

**D-syslog-08 — Dell exported Buffer Log, page 08. Includes historical entries outside the controlled test; not every line belongs to Lab 10.** The local buffer page is retained for event correlation and historical context. Only matching dated events establish the controlled test.
### Dell operational interface cross-check
The two Port Configuration Table pages show configured/operational port information and negotiated speeds where applicable. This is an independent switch-GUI confirmation, not a live poll at the time of writing.
![Dell exported Port Configuration Table, page 01.](images/Part_01/D-ports-01.png)

**D-ports-01 — Dell exported Port Configuration Table, page 01.** The table provides independent device-side interface configuration and operational status at capture time.

![Dell exported Port Configuration Table, page 02.](images/Part_01/D-ports-02.png)

**D-ports-02 — Dell exported Port Configuration Table, page 02.** The table provides independent device-side interface configuration and operational status at capture time.
Cisco GUI: Status and Statistics > System Summary; SNMP > Engine ID, Views and Groups (context only); Administration > System Log > Log Settings and Remote Log Servers; Administration > System Log > RAM Memory; Port Management > Port Settings; Status and Statistics > Interface. Screenshots confirm the actual device, logging settings, interface status and counters. Existing SNMP configuration was not reconstructed or changed.
![Cisco system summary and physical port visualization (asset identifiers withheld).](images/Part_05/E225.png)

**E225 — Cisco system summary and physical port visualization (asset identifiers withheld).** The system summary confirms that the Cisco GUI is accessible independently of Grafana.
As with Dell, the SNMP pages are contextual rather than a new security configuration. Sensitive engine, group and user values are not reproduced.
![Cisco SNMP engine ID page title (earlier lab; values withheld).](images/Part_05/E226.png)

**E226 — Cisco SNMP engine ID page title (earlier lab; values withheld).** Engine identifiers are withheld; the page is retained as GUI navigation evidence.

![Cisco SNMP views page title (earlier lab; values withheld).](images/Part_05/E227.png)

**E227 — Cisco SNMP views page title (earlier lab; values withheld).** Prior view configuration is not reproduced as a new lab.

![Cisco SNMP groups page title (earlier lab; values withheld).](images/Part_05/E228.png)

**E228 — Cisco SNMP groups page title (earlier lab; values withheld).** Group configuration details are withheld to preserve access-control confidentiality.
The local Cisco logging settings and remote host configuration establish how the existing stream reached the collector. The RAM log provides direct switch-side link and fan-event evidence.
![Cisco log settings and severity controls.](images/Part_05/E229.png)

**E229 — Cisco log settings and severity controls.** Logging severity and destinations explain what messages the switch generates.

![Cisco remote log-server configuration.](images/Part_05/E230.png)

**E230 — Cisco remote log-server configuration.** Remote syslog configuration corroborates the delivery path.

![Cisco RAM log event records.](images/Part_05/E231.png)

**E231 — Cisco RAM log event records.** The local RAM log independently substantiates the source events.
Finally inspect physical port settings and interface counters. These establish that the device GUI reported operational port and traffic data; the counters are not substitutes for the time-correlated syslog incident sequence.
![Cisco port settings and operational status.](images/Part_05/E232.png)

**E232 — Cisco port settings and operational status.** Port settings corroborate operating-state and interface information.

![Cisco interface statistics / counters, first portion.](images/Part_05/E233.png)

**E233 — Cisco interface statistics / counters, first portion.** Counters provide an additional snapshot of traffic at the device.

![Cisco interface statistics / counters, continuation.](images/Part_05/E234.png)

**E234 — Cisco interface statistics / counters, continuation.** The continuation preserves the remaining interface counter evidence.

## 13 — Risk acceptance and closure
The Cisco fan indicator blinked amber/green, and the switch emitted frequent Fan status changed - operational / not operational logs. The owner reports keeping the switch running continuously for roughly one month without observed interruption or changes in fan sound. This is a documented operational risk acceptance, not a finding that the fan is healthy. No fan-failure email rule was added because the repetitive transitions would create notification fatigue; fan warnings remain visible in the dashboard. Thermal monitoring, checking airflow and fan health, repair or replacement are recommended. Do not infer unattended operation is safe from a month of observed uptime.

The final save advice was to undo temporary HTTP where originally disabled, then copy running-config startup-config on each switch. Verify no unsaved intended changes, confirm the Dell does not carry a production-critical dependency, expect link-down alerts and lost downstream connectivity if it is powered off, and only disconnect power after the configuration save has completed. This was guidance, not confirmed execution.

An event-based alert is not a persistent port-state alarm: after three minutes with no new down log it can resolve even if a port stays disconnected. The zero fallback can also mask a missing stream. For a future enhancement, alert on explicit interface state via existing SNMP metrics and separately monitor ingestion health, SMTP/notification delivery and Loki readiness. UDP syslog is best-effort and not encrypted; restrict it to trusted management networks.

## 14 — Validation matrix and outcome
- Cisco file collection — Pass, pre-existing collection remained active.
- Dell packet arrival and file collection — Pass after 0640 syslog:adm remediation.
- Dell forced log rotation and post-rotation writes — Pass.
- Loki readiness and Alloy file ingestion — Pass after correcting service command.
- Historical and live Grafana filtering — Pass for both vendors.
- Dashboard import and sixteen panels — Pass.
- Cisco physical link-down, STP and link recovery — Pass.
- Dell physical link-down, VLAN/STP/authorization correlation and recovery — Pass.
- Gmail contact-point test — Pass.
- Cisco real firing email and resolved email — Pass.
- Dell real firing email and Grafana Normal state — Pass; Dell physical resolved email not captured.
- Existing SNMP/AAA/metrics services — Active during regression check; no complete fresh AAA retest.
- 30-day log retention — Configured, not verified over elapsed time.
- Both switch GUIs — Visual confirmation passed.
- Final save, HTTP rollback and Dell shutdown — Instructions only; not evidenced as completed.

Result: Automated alert notifications — Tested successfully (actual Cisco and Dell physical link-down events automatically triggered Gmail; Cisco resolved email received and both rules returned to Normal). The lab delivered an end-to-end operations workflow from network event to indexed log, visual investigation, alert and notification, with no modification of unrelated lab projects.

## Evidence and scope note
Evidence IDs E149–E234 refer to 86 conversation screenshots captured during Lab 10. C01–C16 identify the 16 newly supplied camera photographs. The photographs are integrated at the relevant physical action and state in the story, and have no reliable embedded capture times. Screenshots are placed with the incident they establish, so E208 is intentionally moved next to Cisco recovery rather than the later Dell capture sequence. The three supplemental Dell print exports contribute 12 rendered pages; the Cisco ZIP contained 10 exact duplicate captures, and the Dell ZIP contained 9 near-identical PNG copies of the nine Dell captures. Duplicates are represented once, and screenshots 001–148 belong to earlier labs and are intentionally excluded. The complete illustrated inventory comprises 114 distinct evidence items (86 screenshots + 12 Dell report pages + 16 camera photos). Commands were consolidated from the transcript: repeated diagnostics and unsuccessful variants are discussed where material, not preserved as leaked raw console history. All evidence was rasterized and re-encoded; sensitive regions masked/cropped. This is a case study of recorded results, not an independent live test or an assertion of present device state.
