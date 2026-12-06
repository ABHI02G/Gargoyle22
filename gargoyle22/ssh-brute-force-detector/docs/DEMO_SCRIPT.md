# Gargoyle22 demonstration plan (about 2 minutes)

Record only your own lab. Use a 130-column terminal, enlarge the font for readability,
and keep the client terminal beside the server dashboard. Do not show passwords,
private keys, browser sessions or account tokens. Identify synthetic footage clearly.

| Time | Screen | Narration |
| --- | --- | --- |
| 0:00–0:15 | Gargoyle22 control center | “Gargoyle22 monitors SSH authentication events and can temporarily block repeated failures.” |
| 0:15–0:35 | Synthetic lab overview | “This demonstration uses generated data: the cards show recorded events, threshold crossings and stored bans.” |
| 0:35–0:50 | Events, Bans and expanded Actions record | “All controls stay inside the app: profile setup, filtering, action details, unblocking and audit export.” |
| 0:50–1:20 | Real lab: enforcement dashboard beside client | “Here the detector reads the Linux journal. Repeated failed logins from my test client trigger a temporary ban.” |
| 1:20–1:40 | A NEW client SSH connection times out; nftables entry visible | “A new connection from the test client is blocked. My Windows management address is exempt.” |
| 1:40–1:55 | Post-expiry successful connection | “After the configured expiry, access returns.” |
| 1:55–2:10 | Control center and test result | “Built with Python, SQLite, curses and nftables; includes a setup wizard, audit export and automated tests.” |

Capture the actual ban before editing the video. If you shorten the 60-second wait,
label the cut as “after expiry”; do not imply an exact measured interval from cuts.
Keep any production-readiness claims out of the demonstration. The screenshot
previews shipped with the project are rendered synthetic data, not enforcement proof.

GitHub and portfolio publishing still require the user's target repository and
portfolio destination. No external publication is performed by this release.
