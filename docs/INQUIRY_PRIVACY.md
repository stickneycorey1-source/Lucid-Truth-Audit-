# Inquiry Form Privacy and Retention

The LTA website accepts pilot applications and commercial inquiries through the public inquiry endpoint.

## Information collected
The form collects the submitter's name, business email, organization, optional role and deployment context, a short use-case description, timeline, expected outcomes, and consent confirmation. Do not submit prompts, model inputs, customer records, credentials, secrets, health information, payment-card data, or other regulated or sensitive personal information.

## Purpose and access
Information is used only to review and respond to the submitted commercial inquiry. Records are stored in a separate SQLite database, not in the cryptographic audit ledger. The public endpoint does not provide a way to read submitted records. Retrieval requires an administrator API key with the configured admin role.

The application attempts to restrict database file permissions to owner read/write (0600). This is not application-level encryption. Protection of the persistent volume, backups, host, and administrator credentials remains an operator responsibility.

## Retention
Records become eligible for deletion 90 days after submission. Expired records are purged when a new inquiry is submitted or an administrator opens the inquiry list; if the service receives no such activity, expired rows may remain in the database until the next purge-triggering operation. Records retained separately as part of a signed customer agreement are outside this intake database and governed by that agreement.

## Automated messages
The form does not send automatic email confirmations or route submissions to a third-party marketing platform. The page confirms receipt only after the application accepts the submission.

## Operator responsibilities
Before promoting this form to a broad public audience, the operator should publish the responsible controller's legal identity and a monitored privacy contact, confirm applicable privacy-law obligations, and review the hosting provider's disk and backup controls. This technical notice is not a legal opinion or a substitute for a jurisdiction-specific privacy notice.
