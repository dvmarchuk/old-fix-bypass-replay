# Gitea has improper access control for uploaded attachments

Ids: GHSA-hgr3-x44x-33hx, CVE-2026-20736
Published: 2026-01-23

Gitea does not properly verify repository context when deleting attachments. A user who previously uploaded an attachment to a repository may be able to delete it after losing access to that repository by making the request through a different repository they can access.
