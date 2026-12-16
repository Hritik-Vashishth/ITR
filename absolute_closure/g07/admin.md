# Real independent administrator setup (not yet qualified)
Do not perform both roles under the same owner account. Select a consenting administrator on a separately administered machine/account, with independent control of the witness DB, SSH host key and signing private key. Existing resources only; no paid provider required. Real qualification requires both administrators and an authenticated out-of-band exchange of the SSH host fingerprint and public-key SHA256. The owner does not receive the private key or access to the database. Do not auto-enable any endpoint or SSH permission.

On the administrator's machine, with Python 3.10+ and existing OpenSSL, use the published script pinned by Git blob hash; keep authority directory and key owner-only. Example commands (choose your own absolute paths):
```sh
umask 077
mkdir -m 700 "$HOME/itr-witness-admin"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$HOME/itr-witness-admin/private.pem"
openssl pkey -in "$HOME/itr-witness-admin/private.pem" -pubout -out "$HOME/itr-witness-admin/public.pem"
python3 -B /verified/itr_external_witness.py admin-enroll "$HOME/itr-witness-admin" itr-closure "$HOME/itr-witness-admin/private.pem" > "$HOME/itr-witness-admin/genesis.json"
```
Send only public.pem, genesis.json, independently authenticated public key SHA256 and SSH host fingerprint to owner. Administrator explicitly arranges an existing SSH forced-command account restricted to the exact admin-serve invocation (no shell access or forwarding). The existing authorized-key policy must be administrator-reviewed before enabling; the script does not change it.
```
python3 -B /verified/itr_external_witness.py admin-serve /absolute/admin-dir /absolute/private.pem
```
Owner checks authenticated fingerprints, configures existing verified known_hosts/SSH alias by their standard approved method, uses separate local mode-0700 directory and the supplied public/genesis data:
```sh
umask 077
mkdir -m 700 "$HOME/itr-witness-client"
python3 -B /verified/itr_external_witness.py client-enroll "$HOME/itr-witness-client" /verified/genesis.json /verified/public.pem
python3 -B /verified/itr_external_witness.py client-check "$HOME/itr-witness-client" /verified/public.pem independent-witness-alias
```
Before actually admitting operations, demonstrate independent rollback refusal, unavailable/conflicting witness, key rotation under both administrators, and independent receipt attribution. Requests include fresh challenge nonces. Do not repeat ambiguous advance; inspect independent authority state and local retained intent before an approved reconciliation. Rotation: administrator creates and keeps next key separately, supplies new public pin out of band to owner, transiently enables an independently reviewed forced command with --next-private-key /absolute/new.pem. Owner uses client-check --next-public-key /verified/new-public.pem. After verified dual-signed rotation, administrator replaces forced command with new private key and revokes old key custody according to their policy. Old-client/new-key mismatch holds until both sides correctly transition. No automatic recovery or key reset.
