# External monitor

Run `scripts/external-health-check.sh` from a host that is independent of the
panel. The packaged units run it every two minutes and keep the result in the
journal. Configure `SHEED_HEALTH_WEBHOOK` to forward failures to an external
alerting service; without a webhook, the probe still records failures but no
one is paged if the monitor host itself is down.

```sh
install -m 0755 scripts/external-health-check.sh /usr/local/bin/sheed-external-health-check
install -m 0644 packaging/monitor/systemd/sheed-external-health.service /etc/systemd/system/
install -m 0644 packaging/monitor/systemd/sheed-external-health.timer /etc/systemd/system/
install -m 0600 packaging/monitor/external-health.env.example /etc/sheed/external-health.env
systemctl daemon-reload
systemctl enable --now sheed-external-health.timer
```
