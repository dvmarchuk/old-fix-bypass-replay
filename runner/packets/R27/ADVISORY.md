# Gitea may send release notification emails for private repositories to users whose access has been revoked

Ids: GHSA-8fwc-qjw5-rvgp, CVE-2026-0798
Published: 2026-01-23

Gitea may send release notification emails for private repositories to users whose access has been revoked. When a repository is changed from public to private, users who previously watched the repository may continue to receive release notifications, potentially disclosing release titles, tags, and content.
