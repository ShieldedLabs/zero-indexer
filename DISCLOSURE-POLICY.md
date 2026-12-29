# Shielded Labs security disclosure policy

This document holds Shielded Labs' security disclosure terms. It is linked from each repository's `SECURITY.md` for the embargo, response, and bounty terms, and lives in SL's zero-indexer repository.

## Who this covers

Under this policy, Shielded Labs (SL) receives, triages, and discloses security vulnerabilities in two cases:

- Software SL maintains: zero-indexer (the shim and hub privacy indexer; see [SECURITY.md](./SECURITY.md)), Zodiac Markets, the zsdk SDKs, and the other experiments in SL's Infinity repository.
- Zcash software that SL's own security research examines, including upstream projects such as Zebra, lightwalletd, Zaino, librustzcash, and Zakura.

SL works under bilateral security agreements with the Zcash Foundation, ZODL, and the other core Zcash organizations. SL extends those agreements to its own staff and contractors through this policy.

## Reporting a vulnerability to Shielded Labs

Use the Shielded Labs security disclosure group on Signal:

1. Join the triage group: <https://signal.group/#CjQKICZtmwnx-qJlNzqu9ACZno_s9hMZhELfjod-KBGXVXxUEhA-p8Ai5BgwAVVllZvDV6tb>
2. The group is a waiting room. After admission, say only that you have a report. Keep the details out of the waiting room.
3. SL moves you into a private group with the relevant people. Disclose the details there.

Keep vulnerability details out of public issues, pull requests, and discussions until SL agrees to disclosure.

## Response times

SL aims to:

- Acknowledge a report within 3 business days.
- Return an initial assessment, with validity and severity, within 10 business days.
- Send a status update at least every 14 days while the issue is open.

## Coordinated disclosure and embargo

- SL discloses under coordinated disclosure. A finding stays embargoed until a fix is deployed, with a target of 90 days from triage. For a fix that requires a network upgrade, such as a consensus or cryptography issue, SL agrees a longer embargo with the reporter and discloses on the agreed date.
- For a finding that affects more than one Zcash implementation, SL coordinates with every affected organization under its bilateral agreements before any public disclosure.
- SL credits the reporter in the public advisory, unless the reporter asks to stay anonymous.
- SL publishes advisories for the software it maintains first, then widens coverage to external targets.

## Bounties

Shielded Labs does not operate a bug bounty program. Submitting a vulnerability report does not entitle the reporter to compensation.

At its sole discretion, Shielded Labs may consider a bounty for a critical vulnerability in a mission-critical system. This includes production software that the Zcash mainnet or its users rely on, such as full nodes and wallets.

Shielded Labs determines the severity of each vulnerability during triage, whether the affected system is mission-critical, and whether to award a bounty and in what amount. Any payment is a one-time exception and does not establish a precedent for future reports.

## Sign-off

- The red-team lead triages each report for validity and severity. A second member of the security team reviews the triage.
- An SL executive approves public disclosure of any critical or supply-affecting finding.

## Findings from SL's own research

When SL's red team finds a vulnerability in software another organization owns:

- SL reports it privately to that organization through its security channel (for example, GitHub private vulnerability reporting on `ZcashFoundation/zebra`), under the bilateral agreement.
- SL holds any public report until the owner ships a fix.
- The embargo, credit, and coordination terms above also hold here.

## SL-operated infrastructure

SL runs infrastructure built on other organizations' software, such as the DNS seeder fleet. Report a vulnerability in that software to the software's owner, for the seeder fleet the Zcash Foundation, under the bilateral agreement. SL handles the operational response and coordinates the fix.

## Handling embargoed information

- Embargoed finding details are exploit-grade. Keep them on a need-to-know basis.
- Keep audit state and proof-of-concept code local and encrypted. Use no cloud tools, no CI, and no public repositories for embargoed material.

## Trading blackout

Anyone who learns of an embargoed finding is under a trading blackout, from that moment until 48 hours after the finding is public. During the blackout they must not:

- Trade ZEC, or any Zcash-related asset or derivative.
- Pass the finding to anyone outside the embargo.

SL staff, SL contractors, and everyone admitted to an embargoed discussion are under the blackout.

## Safe harbor

SL will not pursue legal action against a researcher for security research and reporting done in good faith under this policy, as long as the researcher:

- Reports through the channel above and respects the embargo.
- Avoids privacy violations, data destruction, and disruption of live services.
- Exploits a finding only as far as needed to demonstrate it, and holds no data longer than needed to report it.
- Takes no funds or assets, and promptly returns in full anything obtained while demonstrating a finding.

This safe harbor is SL's own. It does not bind the Zcash Foundation, the upstream projects, or any third party.

## Out of scope

- Wallet-local concerns. In the Zcash wallet app threat model, these belong to the wallet. Report them to the wallet's maintainers.
- Third-party indexers, including an indexer behind a shim. Report these to their maintainers.
- Volumetric denial of service, spam, and findings that need physical access or social engineering of SL staff.
