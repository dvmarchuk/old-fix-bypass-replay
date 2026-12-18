# Gitea improperly exposes issue and pull request titles

Ids: GHSA-2vgv-hgv4-22mh, CVE-2026-20800
Published: 2026-01-23

Gitea's notification API does not re-validate repository access permissions when returning notification details. After a user's access to a private repository is revoked, they may still view issue and pull request titles through previously received notifications.
