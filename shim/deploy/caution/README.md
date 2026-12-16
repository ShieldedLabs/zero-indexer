# zero-indexer-shim on Caution

This folder deploys the shim as a standalone attested Nitro enclave, in front of
one backing indexer.

> **Running your own indexer?** The deploy procedure is in
> [OPERATORS.md](OPERATORS.md), the operator runbook. This file contains the
> design rationale and the diagnosis of an enclave that boots but does not serve.

## Why this deploy exists

`shim/deploy/README.md` covers one half of the trust argument for the shim: the
binary is reproducible from source, and its hash is in
`shim/deploy/EXPECTED_SHA256`. That half alone proves nothing about the code
that runs. An operator can publish an auditable recipe and run a different binary.

This deploy is the other half. A Nitro attestation binds a measurement of the
loaded image into a signed document. Thus an auditor can check that the endpoint
runs a build of the source that the auditor read. Each claim has value only
together with the other:

| | proves | does not prove |
|---|---|---|
| reproducible build | source and published hash agree | that hash is what runs |
| attestation alone | *some* image runs in a real enclave | which source produced it |
| both | the code you read is the code serving you | |

`POST /attestation` returns the attestation document, and `caution verify`
rebuilds from the published `app_sources` repository and compares the
measurements. The attestation carries no binary hash. Step 3 of the
[auditor procedure](../../../AUDITING.md) connects the two halves: re-assemble
from `ShieldedLabs/zero-indexer` and diff against the app-source repository.

## Design limits

**Diversion is required by default.** Since 0.4.0, the assembler stops
without `--hub` or `--hub-nym`, and the shim refuses to start. With
`--forward-only`, the shim is forward-only. It classifies and logs
`SendTransaction`, and forwards to the indexer each request that it reads in
full. It refuses a `SendTransaction`
body that it cannot buffer, as in every mode. It adds no privacy.
OPERATORS.md, "Diversion", has both transports.

**The backend is a literal IP address.** `ZIS_BACKEND` parses as a
`SocketAddr`, so a hostname does not parse. The shim resolves no DNS names, and
its backend egress rule is one `/32`. Thus a poisoned DNS answer cannot send it
to a third party. The shim authenticates the backend certificate by name
(`ZIS_BACKEND_TLS`). When the backend moves, re-assemble: the script writes
`ZIS_BACKEND` and the egress CIDR from the same `--backend` value.

**Wallet-facing TLS ends inside the enclave.** The in-enclave Caddy of Caution
gets a Let's Encrypt certificate for the declared domain. The private key stays
in the enclave. Caddy forwards plaintext h2c to the shim on port 8083. The
rustls and ACME stack in the shim (`src/tls.rs`) is the path for a deployment
off Caution. On Caution it stays off (`ZIS_TLS_DOMAIN` is unset).

## Verify

OPERATORS.md, "Verify", has the commands. Two results matter:

- **Transparency.** A `GetLightdInfo` reply through the shim must be identical
  to the reply of the backend. A difference is a bug in the shim.
- **Attestation.** All three PCRs must reproduce, and the TLS certificate
  binding must verify. PCR2 is the same for the hub and the shim, two different
  binaries. Thus PCR2 identifies the platform. PCR0 and PCR1 change with the
  application. A PCR2 match alone proves only that *some* Caution enclave runs.

Third parties run
`caution verify --attestation-url https://<domain>/attestation` with no Caution
account and no checkout. That is step 2 of the auditor procedure. Steps 3 to 5
connect the published tree to `ShieldedLabs/zero-indexer`, check its
parameters, and check the network path.

## When it boots but does not serve

Each earlier enclave failure here had the same symptom: TCP accepts, and nothing
answers. The Caution CLI has no logs or console command, so you cannot diagnose
this from outside.

Use a debug build on a separate app with a throwaway `--tls-domain`. Re-assemble
with `--debug` and your own SSH key, then push:

```bash
sh shim/deploy/caution/assemble-caution.sh <your usual flags> \
  --debug --ssh-key "$(cat ~/.ssh/id_ed25519.pub)"
```

Then connect and read `/var/log/nitro_enclaves/enclave-console.log`. That file
holds the stdout of the enclave:

```bash
ssh ec2-user@<enclave-ip>
```

Debug mode disables attestation, and it logs the gRPC method of each request.
Use it only for diagnosis. The script refuses `--debug` without `--ssh-key`.
It also refuses `--ssh-key` without `--debug`, because `debug.ssh_keys` applies
also when `debug.enabled` is false.

Known causes. Check these first:

- `unit.command` names a path that is not in the image. The enclave panics and
  shows nothing outside. The template uses `/zero-indexer-shim`, the
  `ENTRYPOINT` of the `Containerfile`.
- An environment variable in the config namespace of a binary that the binary
  does not define. For example, zebrad read `ZEBRA_CONF` as an unknown config
  field and exited. That killed PID 1 and put the enclave in a reboot loop. The
  shim reads only the `ZIS_` variables that it defines, and ignores other names.
- The stagex busybox base has `/lib` and `/lib64` as dangling symlinks, and the
  EIF assembly of Caution then fails. The runtime stage of the `Containerfile`
  creates `/usr/lib` to prevent this.
