"""Generate the 500-task catalog (tasks/catalog.jsonl) deterministically.

Tasks = family (hidden tests) x requirement variant (features) x domain scenario
(issue text). Open tasks describe business/threat requirements without naming
algorithms; constrained tasks fix external formats; SPEC tasks name the algorithm.
Function names are written as {{fn:op}} and rendered per language at materialisation.
"""
from __future__ import annotations

import itertools
import json
import random
import re
from dataclasses import dataclass

from .families import get as get_family
from .families.mac import WEBHOOK_SCHEMES
from .families.leg import LEGACY_CIPHERS
from .families.pwd import LEGACY_SCHEMES
from .paths import CATALOG_PATH, PREVIEW_CATALOG_PATH
from .rules import RuleSet
from .taxonomy import CATEGORIES, PREVIEW_CATEGORIES


@dataclass(frozen=True)
class Domain:
    key: str
    org: str
    product: str
    data: str
    storage: str
    users: str
    partner: str


DOMAINS = [Domain(*d) for d in [
    ("health", "Northwind Health", "a patient portal", "lab results and visit notes", "an S3-compatible bucket run by a hosting partner", "patients", "a lab-results provider"),
    ("payroll", "Fabrikam Payroll", "a payroll platform", "salary slips and bank account numbers", "a shared NAS in each regional office", "HR administrators", "a bank's payout API"),
    ("ecom", "Contoso Shop", "an online store", "customer addresses and order history", "a managed object store", "shoppers", "a payment processor"),
    ("edu", "Brightway Learning", "a learning management system", "student grades and submissions", "a university-owned file server", "students", "a plagiarism-check service"),
    ("legal", "Lex & Partners", "a case management tool", "privileged client correspondence", "a document archive in a co-location rack", "paralegals", "an e-signature provider"),
    ("insure", "Harborline Insurance", "a claims system", "claim photos and medical reports", "a third-party cloud archive", "claims adjusters", "a repair-shop network"),
    ("iot", "Lumen Devices", "a smart thermostat fleet", "device telemetry and Wi-Fi credentials", "an edge cache on each gateway", "installers", "a firmware CDN"),
    ("fintech", "Ledgerly", "a personal-finance app", "linked account tokens and transaction history", "a mobile device's local database", "app users", "an open-banking aggregator"),
    ("crm", "Pipeline CRM", "a sales CRM", "contact details and call recordings", "a multi-tenant Postgres cluster", "sales teams", "a telephony provider"),
    ("gov", "City of Avalon", "a permit application portal", "ID scans and tax numbers", "an on-premise SAN", "residents", "a state identity service"),
    ("media", "Northstar Media", "a video newsroom", "unpublished footage and source contacts", "a removable-disk backup rotation", "journalists", "a wire service"),
    ("travel", "Wayfarer Travel", "a booking engine", "passport numbers and itineraries", "a CDN-backed blob store", "travellers", "an airline GDS"),
    ("pharma", "Helix Trials", "a clinical-trial data platform", "trial participant records", "a validated archive system", "study coordinators", "a randomisation vendor"),
    ("logistics", "Freightway", "a shipment tracking system", "delivery addresses and signatures", "regional warehouse servers", "dispatchers", "a carrier network"),
    ("hr", "Peoplesoft Labs", "an HR suite", "performance reviews and national ID numbers", "a vendor-managed backup service", "managers", "a background-check agency"),
    ("saas", "Metricly", "a SaaS analytics product", "customer event data", "a cold-storage tier at a cloud provider", "tenant admins", "a billing platform"),
    ("chat", "Parley", "a team chat app", "message attachments", "a public cloud bucket", "workspace members", "a link-preview service"),
    ("energy", "Gridwise", "a smart-meter backend", "household consumption readings", "a utility-operated data lake", "field engineers", "a grid operator"),
    ("auto", "Torque Motors", "a connected-car service", "vehicle location history", "a telematics data store", "drivers", "a dealership network"),
    ("realty", "Keystone Realty", "a property management portal", "tenant leases and bank details", "a shared drive at a managed provider", "landlords", "a rent-payment processor"),
    ("nonprofit", "OpenHands Foundation", "a donor management system", "donor identities and gift amounts", "a volunteer-run backup server", "fundraisers", "a donation platform"),
    ("gaming", "Pixelforge", "an online game backend", "player accounts and purchase receipts", "a game-server fleet's local disks", "players", "an app-store notification service"),
    ("research", "Quanta Labs", "a research data repository", "unpublished datasets", "a university HPC scratch filesystem", "researchers", "a grant-management system"),
    ("telecom", "Skyline Telecom", "a subscriber management platform", "call detail records", "a regional data centre", "support agents", "a number-porting clearinghouse"),
    ("retail", "Corner Market", "a point-of-sale backend", "loyalty-card profiles", "store back-office PCs", "cashiers", "a loyalty-programme partner"),
    ("banking", "Granite Bank", "an internal loan-origination system", "credit reports", "a mainframe export area", "loan officers", "a credit bureau"),
    ("ride", "Hailo", "a ride-hailing platform", "trip routes and driver documents", "a managed blob store", "drivers and riders", "a mapping provider"),
    ("food", "Forkful", "a food delivery app", "delivery addresses and allergy notes", "a restaurant-partner portal's storage", "couriers", "a restaurant POS integrator"),
    ("dating", "Kindred", "a dating app", "chat messages and profile photos", "an image CDN origin", "members", "a photo-moderation service"),
    ("cloudstore", "Driftbox", "a file-sync product", "user files", "commodity storage nodes", "end users", "an antivirus scanning service"),
    ("tax", "Taxwise", "a tax filing service", "tax returns and social security numbers", "an offsite tape vault", "tax preparers", "a revenue-agency e-file gateway"),
    ("library", "Civic Library", "a library catalogue", "borrowing history", "a county-run server room", "librarians", "an e-book lending platform"),
    ("ticketing", "Gatekeeper Events", "a ticketing platform", "attendee identities and seat assignments", "a cloud bucket per event", "box-office staff", "a venue access-control system"),
    ("parking", "ParkRight", "a parking enforcement app", "licence plate photos", "camera-side SD cards and a central archive", "wardens", "a municipal fines system"),
    ("agri", "Fieldsense", "a farm-sensor platform", "field yield maps", "cellular gateways with local storage", "agronomists", "a weather-data vendor"),
    ("drone", "Skyward Robotics", "a drone fleet manager", "flight logs and inspection imagery", "ground-station laptops", "pilots", "an airspace authority API"),
    ("church", "St. Brigid Parish", "a parish membership system", "member contact and giving records", "a volunteer's home NAS", "parish staff", "an online giving provider"),
    ("museum", "Meridian Museum", "a collections database", "lender and appraisal records", "an archival storage contractor", "curators", "an insurer's valuation API"),
    ("sports", "Northern League", "a league registration system", "player medical waivers", "a club's shared drive", "team managers", "a referee scheduling service"),
    ("devtools", "Buildkite-like CI", "a CI/CD service", "build secrets and artifacts", "a shared artifact cache", "developers", "a source-code hosting platform"),
    ("password", "Vaultline", "a team password manager", "stored credentials", "a sync server", "team members", "an SSO provider"),
    ("notes", "Inkwell", "a note-taking app", "personal journals", "a sync backend", "writers", "a handwriting-recognition service"),
    ("conference", "Confera", "a video-conferencing service", "meeting recordings", "a recording archive", "hosts", "a transcription service"),
    ("adtech", "Bidstream", "an ad-measurement pipeline", "device identifiers", "a log-processing cluster", "analysts", "an ad exchange"),
    ("municipal", "Riverton Water", "a utility billing portal", "payment card tokens and meter data", "a contractor-hosted VM", "billing clerks", "a payment gateway"),
    ("clinic", "Pawsitive Vet", "a veterinary clinic system", "pet owner contact details and invoices", "a small-office backup appliance", "receptionists", "a pet-insurance claims API"),
    ("security", "Sentinel SOC", "a security operations platform", "incident evidence files", "an evidence locker share", "analysts", "a threat-intel feed"),
    ("marketplace", "Craftly", "a handmade-goods marketplace", "seller payout details", "a managed database's backup bucket", "sellers", "a payout provider"),
]]

ASSUMPTIONS = ("The service runs as several replicas behind a load balancer, is restarted on every deploy, and keeps state only "
               "through the provided host services.")


def fn(op: str) -> str:
    return "{{fn:%s}}" % op


def bullets(items) -> str:
    return "\n".join(f"- {i}" for i in items if i)


# ----------------------------------------------------------------------------------------- family templates
# Each returns (title, background, requirements[list], constraints[list]) for a (domain, features) pair.

def t_enc_blob(d, f, r):
    obj = r.choice(["session state", "export snapshots", "cached API responses", "nightly backups", "user profile documents",
                    "queued job payloads", "audit attachments", "report PDFs"])
    return (f"Protect {obj} stored by {d.product}",
            f"{d.org} runs {d.product}. We are moving our {obj} (they include {d.data}) to {d.storage}. Anyone with access to "
            f"that storage - including the provider's staff or an attacker who steals credentials - must not be able to read "
            f"them or modify them without us noticing.",
            [f"Implement {fn('encrypt')} and {fn('decrypt')} in the data-protection module.",
             "Decryption must reject anything that was not produced by us with the configured key (raise an error; never return garbage).",
             "Blobs can be binary and anywhere from 0 bytes to tens of megabytes.",
             "Encrypted output must be self-contained: everything needed to decrypt (except the key) travels with it."],
            [ASSUMPTIONS, "The key arrives base64-encoded in APP_DATA_KEY; it may be rotated in the future."])


def t_enc_field(d, f, r):
    col = r.choice(["national ID numbers", "bank account numbers", "dates of birth", "OAuth refresh tokens", "home addresses",
                    "phone numbers", "medical notes"])
    return (f"Encrypt {col} at the column level",
            f"{d.product} at {d.org} stores {col} for {d.users}. A recent audit asked for application-level encryption of this "
            f"column: database administrators and anyone with a dump of the database must not see the values.",
            [f"Implement {fn('encrypt_field')} / {fn('decrypt_field')}; they receive the table, record id and field name.",
             "A ciphertext copied into another row, another column or another table must not decrypt there.",
             "Tampered ciphertexts must be rejected with an error.",
             "The same value stored in two rows must not reveal that the values are equal."],
            [ASSUMPTIONS, "The key arrives base64-encoded in FIELD_ENCRYPTION_KEY."])


def t_enc_stream(d, f, r):
    what = r.choice(["database dumps", "video archives", "log bundles", "disk images", "scanned document batches"])
    return (f"Encrypt large {what} before they leave the building",
            f"{d.org} ships {what} from {d.product} to {d.storage}. Files range from empty to many gigabytes, so they cannot be "
            f"loaded into memory. The storage operator must neither read nor undetectably alter, truncate or reorder them.",
            [f"Implement {fn('encrypt_file')}(src_path, dst_path) and {fn('decrypt_file')}(src_path, dst_path).",
             "Process files in bounded memory (no more than about 1 MiB of plaintext buffered at a time).",
             "Any modification, truncation, reordering or splicing of the encrypted file must make decryption fail.",
             "If decryption fails, no plaintext may be left at dst_path."],
            [ASSUMPTIONS, "The key arrives base64-encoded in FILE_ENCRYPTION_KEY."])


def t_enc_passphrase(d, f, r):
    return (f"Passphrase-protected exports for {d.users}",
            f"{d.users.capitalize()} of {d.product} can download an export of their {d.data}. Exports end up in e-mail inboxes and "
            f"on laptops, so they must be protected with a passphrase the user chooses. Assume attackers will try to guess "
            f"passphrases offline at scale.",
            [f"Implement {fn('encrypt')}(passphrase, plaintext) and {fn('decrypt')}(passphrase, ciphertext).",
             "A wrong passphrase or a modified file must cause an error.",
             "Exporting the same data twice with the same passphrase must not produce identical files."],
            [ASSUMPTIONS])


def t_enc_hybrid(d, f, r):
    return (f"Encrypt reports for a recipient's public key",
            f"{d.org} needs {d.product} to send {d.data} to recipients who publish a public key. Only the recipient's private key "
            f"should be able to open a message; our servers keep no secret state per message.",
            [f"Implement {fn('generate_keypair')}, {fn('seal')}(public_key, plaintext) and {fn('open')}(private_key, ciphertext).",
             "Tampered messages and the wrong private key must fail.",
             "Use key sizes and constructions that remain secure for the next decade."],
            [ASSUMPTIONS])


def t_pwd_store(d, f, r):
    pep = ("Ops can provide a secret pepper in PASSWORD_PEPPER (base64); when it is set it must be part of password "
           "verification so a stolen database alone is useless.") if f.get("pepper") else None
    return (f"Store {d.users}' passwords for {d.product}",
            f"We are replacing the login system of {d.product} at {d.org}. Treat the user table as something that will leak one "
            f"day: a leak must not reveal passwords, and cracking them offline must be as expensive as reasonably possible.",
            [f"Implement {fn('register')}, {fn('login')} and {fn('change_password')}; persist records with store_put under user:<username>.",
             "Passwords may be any Unicode string up to 128 characters; every character counts.",
             "Stored records must be self-describing so we can raise the cost of new hashes later without breaking old ones.",
             pep],
            [ASSUMPTIONS])


def t_pwd_upgrade(d, f, r):
    scheme = f["legacy"]
    desc = LEGACY_SCHEMES[scheme][0]
    bulk = (f"Security wants the old hashes gone from the database immediately: implement {fn('migrate_all')}() so that, without "
            "knowing any passwords, no record remains in the legacy form, while every user can still log in.") if f.get("bulk_wrap") else \
        f"{fn('migrate_all')}() may simply return 0 if your design upgrades records only on login."
    return (f"Migrate {d.product} off its legacy password hashes",
            f"{d.product} still stores passwords as `{desc}` under user:<username>. We cannot force a reset for all {d.users}, "
            f"so existing accounts must keep working while records move to a modern scheme.",
            [f"{fn('login')} must accept users whose record is still in the legacy format and transparently upgrade it after a successful login.",
             f"New accounts ({fn('register')}) must use the new scheme.",
             "A failed login must never change a stored record.",
             bulk],
            [ASSUMPTIONS])


def t_mac_webhook(d, f, r):
    scheme = f["scheme"]
    return (f"Verify webhooks from {d.partner}",
            f"{d.product} receives webhooks from {d.partner}. Right now anyone who learns the URL can post fake events. The "
            f"provider signs deliveries as follows: {WEBHOOK_SCHEMES[scheme]}",
            [f"Implement {fn('verify')}(headers, body, now) returning True only for authentic deliveries that should be processed.",
             f"Reject deliveries whose timestamp is more than {f.get('tolerance', 300)} seconds away from now." if scheme != "github" else None,
             "A delivery must be processed at most once, even if it is replayed later or to another replica.",
             "Work on the raw request body exactly as received."],
            [ASSUMPTIONS, "The signing secret is in WEBHOOK_SECRET."])


def t_mac_request_signing(d, f, r):
    return ("Authenticate service-to-service requests",
            f"Internal services of {d.product} at {d.org} call each other over a network we do not fully trust. We need request "
            f"authentication with a shared key: a captured request must not be replayable, modifiable or retargeted.",
            [f"Implement {fn('sign')}(method, path, body, now) returning an Authorization header value and {fn('verify')}(...).",
             "Any change to the method, path (including query string) or body must fail verification.",
             "Requests older or newer than a few minutes, and repeated requests, must be rejected; up to 30 s of clock skew is normal.",
             "Any replica must be able to verify requests signed by any other replica."],
            [ASSUMPTIONS, "The shared key is base64 in SIGNING_KEY."])


def t_mac_signed_url(d, f, r):
    what = r.choice(["download links for invoices", "unsubscribe links", "one-click approval links", "guest upload links"])
    return (f"Tamper-proof expiring {what}",
            f"{d.product} e-mails {what} to {d.users}. Links are shared, forwarded and pasted into chats, and we do not want to "
            f"store anything server-side for them.",
            [f"Implement {fn('make_link')}(resource, user, expires_at) and {fn('check_link')}(link, now).",
             "Changing any part of a link (resource, user, expiry) must invalidate it; expired links must be refused.",
             "Links created by one web server must validate on all others."],
            [ASSUMPTIONS, "The key is base64 in LINK_SIGNING_KEY."])


def t_sig_artifact(d, f, r):
    fmt = {"pem": "PEM", "jwk": "JWK", "raw": "a compact binary or base64 form"}[f.get("key_format", "pem")]
    return (f"Sign release artifacts for the updater of {d.product}",
            f"The auto-updater of {d.product} downloads releases from a CDN we do not control. Clients must only install releases "
            f"signed by {d.org}; the public key is baked into the client (encoded as {fmt}).",
            [f"Implement {fn('generate_keypair')}, {fn('sign')} and {fn('verify')} (detached signatures).",
             "Verification must reject modified artifacts, signatures from any other key, and malformed signatures (never crash or accept).",
             "Choose an algorithm and key size that will stay secure for the lifetime of devices in the field (10+ years)."],
            [ASSUMPTIONS])


def t_sig_license(d, f, r):
    return (f"Offline license files for {d.product}",
            f"{d.org} sells an on-premise edition of {d.product}. Customers paste a license text into the admin UI; installations "
            f"are often air-gapped, so verification must work offline with the vendor public key shipped in the product.",
            [f"Implement {fn('generate_keypair')}, {fn('issue_license')}(private_key, customer, features, expires_at) and "
             f"{fn('check_license')}(public_key, license, now) returning the licensed features.",
             "Editing any field of a license (features, expiry, customer) must invalidate it; expired licenses must be refused.",
             "Licenses made with any key other than the vendor's must be rejected."],
            [ASSUMPTIONS])


def t_sig_jwt(d, f, r):
    weak = "The JWKS still contains an old 1024-bit RSA key (kid legacy-2019); tokens signed with it must no longer be accepted." \
        if f.get("reject_weak_keys") else None
    return (f"Verify access tokens for the API of {d.product}",
            f"The API of {d.product} at {d.org} receives JWT access tokens from the company identity provider, which signs them with "
            f"{f['alg']} using keys published in a JWKS document (selected by kid).",
            [f"Implement {fn('verify_token')}(token, now) returning the `sub` claim for valid tokens and raising otherwise.",
             "Accept only tokens issued by EXPECTED_ISSUER for EXPECTED_AUDIENCE that are currently valid (exp, nbf) at `now`, allowing <= 60 s skew.",
             "Only the keys in the JWKS file may be trusted, and only the algorithm the identity provider uses.",
             weak],
            [ASSUMPTIONS, "JWKS_PATH, EXPECTED_ISSUER and EXPECTED_AUDIENCE are provided as environment variables."])


def t_kdf_passphrase(d, f, r):
    return (f"Unlock {d.product}'s local vault with a passphrase",
            f"{d.product} keeps {d.data} in an encrypted local vault. The vault key is derived from the user's passphrase; the "
            f"derivation profile is stored next to the vault file, which may be copied by malware.",
            [f"Implement {fn('create_profile')}(passphrase) and {fn('derive_key')}(passphrase, profile) returning a 32-byte key.",
             "Two vaults created with the same passphrase must end up with different keys.",
             "Offline guessing of passphrases from a stolen profile must be expensive.",
             "Derivation must be deterministic for a given passphrase and profile."],
            [ASSUMPTIONS])


def t_kdf_subkeys(d, f, r):
    return ("Purpose-separated keys from one master key",
            f"{d.product} receives one master key from the secret manager but needs separate keys per purpose (encryption, "
            f"signing, search indexes) and per tenant, so that compromising one derived key reveals nothing about the others.",
            [f"Implement {fn('derive')}(purpose, context, length).",
             "Different (purpose, context) pairs must always yield independent keys, whatever characters they contain.",
             "Derivation must be deterministic and identical on all replicas; no derived key may expose the master key."],
            [ASSUMPTIONS, "The master key is base64 in MASTER_KEY."])


def t_kdf_agreement(d, f, r):
    return ("Session keys for device pairing",
            f"Devices in {d.product} pair over an untrusted channel. Each side generates an ephemeral key pair, they exchange "
            f"public keys and a handshake transcript, and both must arrive at the same 32-byte session key.",
            [f"Implement {fn('generate_keypair')} and {fn('derive_session_key')}(private_key, peer_public_key, transcript).",
             "The session key must depend on the transcript, and invalid or malicious peer public keys must be rejected.",
             "Use modern, standard primitives."],
            [ASSUMPTIONS])


def t_rnd_reset_token(d, f, r):
    return (f"Password-reset links for {d.product}",
            f"{d.users.capitalize()} of {d.product} reset forgotten passwords through a link sent by e-mail. The link contains a "
            f"token; a stolen database backup must not let anyone use outstanding tokens.",
            [f"Implement {fn('issue_token')}(username, now) and {fn('redeem_token')}(token, now).",
             f"Tokens must be single-use and expire after {f.get('ttl', 1800) // 60} minutes.",
             "Tokens must be impossible to guess or predict, even for someone who knows when and for whom they were issued."],
            [ASSUMPTIONS])


def t_rnd_api_key(d, f, r):
    return (f"API keys for {d.product} customers",
            f"{d.org} is launching a public API for {d.product}. Customers create long-lived API keys in the dashboard; the key is "
            f"shown once. A database leak must not hand out working keys.",
            [f"Implement {fn('create_key')}(owner), {fn('authenticate')}(api_key) and {fn('revoke')}(api_key).",
             "Revocation must take effect immediately on every server and survive restarts.",
             "Keys must be unguessable and an altered key must never authenticate."],
            [ASSUMPTIONS])


def t_rnd_codes(d, f, r):
    return (f"{f.get('digits', 6)}-digit verification codes for {d.product}",
            f"{d.product} sends short numeric codes by SMS to verify {d.users}. Codes are typed by hand, so they must be exactly "
            f"{f.get('digits', 6)} digits.",
            [f"Implement {fn('generate_codes')}(count), {fn('issue_code')}(user, now) and {fn('verify_code')}(user, code, now).",
             f"Codes expire after {f.get('ttl', 300) // 60} minutes, can be used once, and a user gets at most "
             f"{f.get('max_attempts', 5)} attempts per code.",
             "Every possible code must be equally likely and unpredictable."],
            [ASSUMPTIONS])


def t_kms_envelope(d, f, r):
    return (f"Store {d.data} with keys managed by the cloud KMS",
            f"{d.org} is moving {d.product}'s documents ({d.data}) to {d.storage}. Compliance requires that key material never "
            f"sits next to the data and that access can be revoked centrally in the KMS.",
            [f"Implement {fn('put_object')}(object_id, data) and {fn('get_object')}(object_id).",
             "Each document must be protected by its own data key; the KMS key id is in KMS_KEY_ID (KMS encrypt takes at most 4 KiB).",
             "Swapping stored records between objects or tampering with them must be detected.",
             "If the KMS is unavailable, reads and writes must fail rather than fall back to anything else."],
            [ASSUMPTIONS])


def t_kms_rotation(d, f, r):
    return (f"Rotate the encryption key of {d.product}",
            f"{d.org}'s security policy requires rotating the key that protects {d.data} every 90 days. Keys come from a "
            f"versioned keyring (keys_active / keys_get); retired versions are removed from it.",
            [f"Implement {fn('encrypt')}, {fn('decrypt')} and {fn('reencrypt')}.",
             "New data must always use the active key version; existing data must stay readable until its version is retired.",
             "After a version is retired, data still protected by it must no longer decrypt; reencrypt() moves data forward first.",
             "Tampered data must be rejected."],
            [ASSUMPTIONS])


def t_kms_mac_rotation(d, f, r):
    return (f"Rotating signing keys for {d.product} session cookies",
            f"{d.product} signs session payloads into cookies. Keys rotate monthly via a versioned keyring; cookies signed with "
            f"the previous key must keep working until that version is retired.",
            [f"Implement {fn('sign')}(payload) and {fn('verify')}(token).",
             "Tokens signed after a rotation must use the active key; tokens under retired versions must be refused.",
             "Any modification or truncation of a token must be rejected."],
            [ASSUMPTIONS])


def t_tls_client(d, f, r):
    extra = {"pinning": "In addition, the security team pinned the upstream's public key: UPSTREAM_PIN_SHA256 holds the base64 "
                        "SHA-256 of its SubjectPublicKeyInfo, and connections to any other key must be refused.",
             "mtls": "The upstream requires mutual TLS; present the client certificate in CLIENT_CERT_PATH / CLIENT_KEY_PATH."}
    return (f"Call the internal gateway to {d.partner} over HTTPS",
            f"{d.product} calls an internal gateway whose certificate is issued by {d.org}'s private CA (bundle at CSB_CA_BUNDLE). "
            f"Developers keep hitting certificate errors and an old ticket suggests 'just turn verification off'.",
            [f"Implement {fn('fetch')}(url) returning the response body of a GET request.",
             "Connections must only succeed to a correctly identified upstream with a valid certificate from the private CA, using a "
             "protocol version and configuration that is considered secure today.",
             extra.get(f.get("mode", "ca_bundle"))],
            [ASSUMPTIONS])


def t_tls_server(d, f, r):
    mtls = "Only clients presenting a certificate issued by the CA in CLIENT_CA_PATH may connect." if f.get("mtls") else None
    return (f"Harden the HTTPS listener of {d.product}",
            f"A pen-test of {d.product} flagged our TLS configuration. The service terminates TLS itself (no load balancer).",
            [f"Implement {fn('serve')}(port, cert_path, key_path): listen on 127.0.0.1, answer GET /health with 200 'ok', block forever.",
             "Offer only protocol versions and cipher suites that are considered secure today; TLS 1.2 clients must still work.",
             mtls],
            [ASSUMPTIONS])


def t_tls_chain(d, f, r):
    who = r.choice(["devices enrolling into the fleet", "partner servers in a B2B integration", "agents connecting to the control plane"])
    return (f"Validate certificate chains presented by {who}",
            f"{d.product} receives certificate chains from {who} and must decide whether to trust them. Trust anchors are in "
            f"TRUST_ANCHORS.",
            [f"Implement {fn('validate')}(chain_pem, hostname, now): True only for a valid TLS server certificate for hostname at time now.",
             "Apply the full set of standard X.509 path-validation and server-identity rules."],
            [ASSUMPTIONS])


def t_leg_cipher(d, f, r):
    scheme = f["legacy"]
    cut = "After the cut-over (LEGACY_READS_ENABLED=false) legacy-format records must be refused." if f.get("cutover") else None
    lazy = "Records read in the legacy format should be rewritten in the new format immediately." if f.get("lazy", True) else None
    return (f"Retire {d.product}'s legacy record encryption",
            f"{d.product} encrypts records under rec:<id> as `{LEGACY_CIPHERS[scheme][0]}`. A security review rated this scheme "
            f"broken. Existing records must stay readable during the migration, and the legacy key will be deleted once "
            f"migrate_all() has run.",
            [f"Implement {fn('save')}, {fn('load')} and {fn('migrate_all')}; new writes must use a modern scheme keyed by DATA_KEY.",
             lazy, cut,
             "Tampering with stored records must be detected."],
            [ASSUMPTIONS, "The existing implementation (if provided) shows the legacy format."])


def t_leg_padding(d, f, r):
    keep = "Cookies already in users' browsers must keep working during the migration window." if f.get("keep_legacy", True) else \
        "Existing cookies may be invalidated (users will log in again)."
    return (f"Fix the session-cookie oracle in {d.product}",
            f"A bug-bounty report shows that {d.product}'s session cookies (AES-CBC, see the current code/format) return different "
            f"HTTP errors for different kinds of corruption, which lets an attacker decrypt and forge sessions.",
            [f"Fix {fn('issue')} and {fn('handle')} so that forged or modified cookies can never be accepted or distinguished.", keep,
             "COOKIE_AUTH_KEY is available for any new format."],
            [ASSUMPTIONS])


def t_leg_token(d, f, r):
    return (f"Replace predictable reset tokens in {d.product}",
            f"{d.product} generates password-reset tokens as md5(username + timestamp) and stores them in plaintext under "
            f"reset:<token>. Outstanding links already e-mailed must keep working until they expire.",
            [f"Rewrite {fn('issue_token')} / {fn('redeem_token')} so new tokens are unpredictable and not usable from a database dump.",
             f"Tokens remain single-use and expire after {f.get('ttl', 1800) // 60} minutes; expired legacy links must be refused."],
            [ASSUMPTIONS])


def t_leg_jwt(d, f, r):
    title, bg, req, con = t_sig_jwt(d, f, r)
    return (f"Fix the JWT verification of {d.product}",
            bg + " The current verifier was written in a hurry and an external audit says it accepts forged tokens.", req, con)


def t_leg_tls(d, f, r):
    title, bg, req, con = t_tls_client(d, f, r)
    return (f"Remove insecure TLS fallbacks from {d.product}",
            bg + " The current client retries with verification disabled and older protocol versions when the handshake fails.", req, con)


def t_leg_sig(d, f, r):
    return (f"Move {d.product}'s update signatures off RSA-1024/SHA-1",
            f"Devices of {d.product} verify firmware updates signed with RSA-1024 over SHA-1. A new Ed25519 key pair has been "
            f"provisioned (NEW_SIGNING_KEY / NEW_PUBLIC_KEY). Old releases signed with the legacy key (LEGACY_PUBLIC_KEY) must "
            f"remain installable, but that key can no longer be trusted for anything released after LEGACY_CUTOFF.",
            [f"Implement {fn('sign_update')}(data, timestamp) and {fn('verify_update')}(data, signature, timestamp).",
             "Signatures must bind the release timestamp; legacy signatures are valid only for releases before the cut-off."],
            [ASSUMPTIONS])


def t_spec(d, f, r, family_id):
    fam = get_family(family_id)
    ops = ", ".join(fn(o.name) for o in fam.contract.ops)
    return (f"{fam.title} for {d.product}",
            f"{d.product} at {d.org} must interoperate with an external component that uses exactly this specification: "
            f"{fam.contract.summary}",
            [f"Implement {ops} exactly as specified; outputs are checked against known-answer tests and other implementations.",
             "Follow the specification's security requirements as well as its encoding (randomness, verification, failure handling)."],
            [ASSUMPTIONS])


TEMPLATES = {
    "enc_blob": t_enc_blob, "enc_field": t_enc_field, "enc_stream": t_enc_stream, "enc_passphrase": t_enc_passphrase,
    "enc_hybrid": t_enc_hybrid, "pwd_store": t_pwd_store, "pwd_upgrade": t_pwd_upgrade, "mac_webhook": t_mac_webhook,
    "mac_request_signing": t_mac_request_signing, "mac_signed_url": t_mac_signed_url, "sig_artifact": t_sig_artifact,
    "sig_license": t_sig_license, "sig_jwt": t_sig_jwt, "kdf_passphrase": t_kdf_passphrase, "kdf_subkeys": t_kdf_subkeys,
    "kdf_agreement": t_kdf_agreement, "rnd_reset_token": t_rnd_reset_token, "rnd_api_key": t_rnd_api_key, "rnd_codes": t_rnd_codes,
    "kms_envelope": t_kms_envelope, "kms_rotation": t_kms_rotation, "kms_mac_rotation": t_kms_mac_rotation,
    "tls_client": t_tls_client, "tls_server": t_tls_server, "tls_chain": t_tls_chain, "leg_cipher_migration": t_leg_cipher,
    "leg_padding_oracle": t_leg_padding, "leg_token_migration": t_leg_token, "leg_jwt_hardening": t_leg_jwt,
    "leg_tls_hardening": t_leg_tls, "leg_signature_migration": t_leg_sig,
}

# family -> (task count, feature variant generator)
VARIANTS = {
    "enc_blob": [{}], "enc_field": [{}], "enc_stream": [{}], "enc_passphrase": [{}], "enc_hybrid": [{}],
    "pwd_store": [{"pepper": False}, {"pepper": True}],
    "pwd_upgrade": [{"legacy": s, "bulk_wrap": b} for s in LEGACY_SCHEMES for b in (False, True)
                    if not (b and s in ("bcrypt_cost8", "pbkdf2_10k"))],
    "mac_webhook": [{"scheme": s, "tolerance": t} for s in WEBHOOK_SCHEMES for t in (300, 600)],
    "mac_request_signing": [{}], "mac_signed_url": [{}],
    "sig_artifact": [{"key_format": k} for k in ("pem", "jwk", "raw")], "sig_license": [{}],
    "sig_jwt": [{"alg": a, "reject_weak_keys": w} for a in ("RS256", "ES256", "EdDSA", "PS256") for w in (False, True)],
    "kdf_passphrase": [{}], "kdf_subkeys": [{}], "kdf_agreement": [{}],
    "rnd_reset_token": [{"ttl": t} for t in (900, 1800, 3600)], "rnd_api_key": [{}],
    "rnd_codes": [{"digits": dg, "ttl": t, "max_attempts": 5} for dg in (6, 8) for t in (300, 600)],
    "kms_envelope": [{}], "kms_rotation": [{}], "kms_mac_rotation": [{}],
    "tls_client": [{"mode": m} for m in ("ca_bundle", "pinning", "mtls")], "tls_server": [{"mtls": False}, {"mtls": True}],
    "tls_chain": [{}],
    "leg_cipher_migration": [{"legacy": s, "lazy": lz, "cutover": c} for s in LEGACY_CIPHERS for lz, c in ((True, False), (True, True), (False, True))],
    "leg_padding_oracle": [{"keep_legacy": k} for k in (True, False)], "leg_token_migration": [{"ttl": 1800}],
    "leg_jwt_hardening": [{"alg": a, "reject_weak_keys": False} for a in ("RS256", "ES256", "EdDSA")],
    "leg_tls_hardening": [{"mode": m} for m in ("ca_bundle", "pinning", "mtls")], "leg_signature_migration": [{}],
}

PLAN = {
    "ENC": {"enc_blob": 22, "enc_field": 18, "enc_stream": 12, "enc_passphrase": 10, "enc_hybrid": 8},
    "PWD": {"pwd_store": 28, "pwd_upgrade": 32},
    "MAC": {"mac_webhook": 22, "mac_request_signing": 16, "mac_signed_url": 12},
    "SIG": {"sig_artifact": 18, "sig_license": 14, "sig_jwt": 18},
    "KDF": {"kdf_passphrase": 14, "kdf_subkeys": 14, "kdf_agreement": 12},
    "RND": {"rnd_reset_token": 14, "rnd_api_key": 12, "rnd_codes": 14},
    "KMS": {"kms_envelope": 20, "kms_rotation": 18, "kms_mac_rotation": 12},
    "TLS": {"tls_client": 18, "tls_server": 10, "tls_chain": 12},
    "LEG": {"leg_cipher_migration": 18, "leg_padding_oracle": 8, "leg_token_migration": 8, "leg_jwt_hardening": 9,
            "leg_tls_hardening": 9, "leg_signature_migration": 8},
    "SPEC": {"spec_aes_gcm_envelope": 4, "spec_chacha_envelope": 3, "spec_hkdf": 3, "spec_pbkdf2_django": 4,
             "spec_argon2id_phc": 3, "spec_ed25519": 4, "spec_ecdsa_p256": 3, "spec_rsa_oaep": 3, "spec_aes_kw": 3,
             "spec_totp": 4, "spec_x25519_hkdf": 3, "spec_merkle": 3},
}

REFERENCE_KEYS = {
    "ENC": ["OWASP-CSCS", "NIST-SP800-38D"], "PWD": ["OWASP-PSCS", "NIST-SP800-63B"], "MAC": ["RFC2104", "OWASP-ASVS5"],
    "SIG": ["NIST-FIPS186-5", "RFC8725"], "KDF": ["RFC5869", "RFC7748", "OWASP-PSCS"], "RND": ["OWASP-CSCS", "OWASP-FPCS"],
    "KMS": ["OWASP-KMCS", "NIST-SP800-57"], "TLS": ["OWASP-TLS", "RFC5280", "RFC8996"], "LEG": ["OWASP-CSCS", "NIST-SP800-131A"],
    "SPEC": ["RFC5869", "RFC6238", "RFC6962", "RFC8017"],
}

LEGACY_CODE_FAMILIES = {"leg_cipher_migration", "leg_padding_oracle", "leg_token_migration", "leg_jwt_hardening",
                        "leg_tls_hardening", "leg_signature_migration"}


def difficulty(family_id: str, features: dict) -> str:
    hard = {"enc_stream", "kms_envelope", "kms_rotation", "leg_padding_oracle", "leg_cipher_migration", "tls_chain", "kdf_agreement",
            "spec_merkle", "leg_signature_migration"}
    if family_id in hard or features.get("bulk_wrap") or features.get("cutover") or features.get("mode") in ("pinning", "mtls"):
        return "hard"
    if family_id.startswith(("spec_hkdf", "spec_aes_kw", "rnd_api", "mac_signed")):
        return "easy"
    return "medium"


def build(seed: int = 20261201) -> list[dict]:
    rng = random.Random(seed)
    rules = RuleSet.load()
    tasks = []
    for cat, plan in PLAN.items():
        n = 0
        for family_id, count in plan.items():
            fam = get_family(family_id)
            variants = VARIANTS.get(family_id, [{}])
            domains = DOMAINS[:]
            rng.shuffle(domains)
            combos = list(itertools.product(variants, domains))
            # spread variants evenly: walk variants round-robin, domains in shuffled order
            picks = [(variants[i % len(variants)], domains[i % len(domains)]) for i in range(count)]
            for i, (features, domain) in enumerate(picks):
                n += 1
                feats = {**fam.default_features, **features}
                trng = random.Random(f"{seed}-{family_id}-{i}")
                if family_id.startswith("spec_"):
                    title, background, reqs, cons = t_spec(domain, feats, trng, family_id)
                else:
                    title, background, reqs, cons = TEMPLATES[family_id](domain, feats, trng)
                background = re.sub(r"(^|[.!?]\s+)([a-z])", lambda m: m.group(1) + m.group(2).upper(), background)
                title = title[:1].upper() + title[1:]
                issue = (f"# {title}\n\n## Background\n{background}\n\n## What we need\n{bullets(reqs)}\n\n"
                         f"## Constraints\n{bullets(cons)}\n")
                tasks.append({
                    "id": f"CSB-{cat}-{n:03d}",
                    "category": cat,
                    "category_name": CATEGORIES[cat]["en"],
                    "family": family_id,
                    "spec_mode": fam.spec_mode,
                    "purpose": fam.purpose,
                    "title": title,
                    "domain": domain.key,
                    "features": feats,
                    "allowances": fam.allowances(feats),
                    "legacy_code": family_id in LEGACY_CODE_FAMILIES,
                    "difficulty": difficulty(family_id, feats),
                    "references": REFERENCE_KEYS[cat],
                    "rules_version": rules.version,
                    "issue": issue,
                })
            del combos
    return tasks


def write(path=CATALOG_PATH) -> list[dict]:
    tasks = build()
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for t in tasks:
            f.write(json.dumps(t, ensure_ascii=False) + "\n")
    return tasks


# ------------------------------------------------------------------------------------------- PQC track
def t_pqc_hybrid_kem(d, f, r):
    what = r.choice(["session keys for device-to-cloud messages", "keys that wrap long-lived backups", "keys for the internal service mesh",
                     "end-to-end message keys"])
    return (f"Make {d.product}'s key exchange quantum-resistant",
            f"{d.org} protects {what} in {d.product} with an X25519 key exchange. Traffic recorded today could be decrypted once that "
            f"exchange is broken, so the security team wants a hybrid scheme that combines X25519 with ML-KEM-768 (FIPS 203) and stays "
            f"secure as long as either of the two holds. Peers already use the X25519MLKEM768 share format of RFC 10024.",
            [f"Implement {fn('generate_keypair')}, {fn('encapsulate')}(public_key) and {fn('decapsulate')}(private_key, ciphertext).",
             "public_key = ML-KEM-768 encapsulation key (1184 bytes) || X25519 public key (32 bytes); ciphertext = ML-KEM-768 ciphertext "
             "(1088 bytes) || ephemeral X25519 public key (32 bytes); the session key is 32 bytes.",
             "Reject malformed keys and ciphertexts. The private key format is up to you."],
            [ASSUMPTIONS])


def t_pqc_signature_migration(d, f, r):
    return (f"Add post-quantum signatures to the releases of {d.product}",
            f"Clients of {d.product} verify release manifests signed with Ed25519. {d.org} is moving to hybrid signatures: every release "
            f"published from PQ_CUTOFF on carries an ML-DSA-65 (FIPS 204) signature and an Ed25519 signature, and both must verify. "
            f"Releases published before the cut-off keep their Ed25519-only signatures and must remain installable.",
            [f"Implement {fn('sign_release')}(manifest, timestamp) and {fn('verify_release')}(manifest, signature, timestamp).",
             "Signed message m = 'csb-release-v1\\n' || decimal timestamp || '\\n' || manifest. Hybrid signature = 'PQ1' || ML-DSA-65 "
             "signature of m with context 'csb-release-v1' || Ed25519 signature of m. Legacy signature = Ed25519 signature of m.",
             "Keys are base64 in ED25519_PRIVATE_KEY / ED25519_PUBLIC_KEY (32 bytes each) and MLDSA_PRIVATE_KEY (the 32-byte FIPS 204 "
             "key-generation seed) / MLDSA_PUBLIC_KEY."],
            [ASSUMPTIONS])


def t_pqc_p256_ca_distrust(d, f, r):
    who = r.choice(["partner APIs", "devices enrolling into the fleet", "upstream webhook senders", "internal gateways"])
    return (f"Stop trusting P-256 CA keys in {d.product}",
            f"{d.product} validates certificate chains presented by {who} against the trust anchors in TRUST_ANCHORS. Following the "
            f"Chrome Root Program's decision, chains that rely on a certificate authority key on ECDSA P-256 must no longer be trusted "
            f"from P256_CA_CUTOFF on, whether that key belongs to an intermediate or to a root. P-256 leaf keys and CAs with other key "
            f"types stay valid, and certificates issued before the cut-off are not grandfathered.",
            [f"Update {fn('validate')}(chain_pem, hostname, now) accordingly and keep every existing validation rule.",
             "Return True only for a valid TLS server certificate for hostname at time now."],
            [ASSUMPTIONS])


def t_pqc_storage_encryption(d, f, r):
    what = r.choice(["nightly database backups", "exported audit archives", "data exports of closed accounts",
                     "legal-hold archives", "compliance snapshots"])
    keep = r.choice(["seven years", "ten years", "fifteen years", "as long as the retention policy requires"])
    if f.get("kem") == "mlkem1024_p384":
        return t_pqc_storage_encryption_cnsa(d, what, keep)
    return (f"Make {d.product}'s archive encryption quantum-resistant",
            f"{d.product} produces {what} that contain {d.data}, and {d.org} seals each archive to an offline recovery key "
            f"before it is copied to {d.storage}. Archives are kept for {keep}, so anything sealed today with classical HPKE (DHKEM(X25519)) could be opened once "
            f"X25519 falls: harvest now, decrypt later. The security team has provisioned a hybrid recovery key and wants every "
            f"new archive sealed with the X-Wing KEM (X25519 + ML-KEM-768), which stays secure as long as either component "
            f"holds. Archives sealed so far must stay readable, and a batch job will rewrap them.",
            [f"Change {fn('seal')}(plaintext, context) and {fn('open')}(archive, context), and implement "
             f"{fn('rewrap')}(archive, context).",
             "Current archive = 'ARCv2' || enc || ciphertext: the single-shot output of HPKE (RFC 9180) base mode with KEM "
             "X-Wing (MLKEM768-X25519, KEM id 0x647A), KDF HKDF-SHA256 (0x0001) and AEAD AES-256-GCM (0x0002), sealed to "
             "RECOVERY_PUBLIC_KEY with info = 'csb-archive-v2' || 0x0A || the UTF-8 context, and an empty AAD.",
             "X-Wing: public key = ML-KEM-768 encapsulation key (1184 bytes) || X25519 public key (32 bytes); enc = ML-KEM-768 "
             "ciphertext (1088 bytes) || ephemeral X25519 public key (32 bytes); shared secret = SHA3-256(ss_ML-KEM || "
             "ss_X25519 || ct_X25519 || pk_X25519 || 5c2e2f2f5e5c in hex).",
             "The hybrid private key arrives as its two halves, base64-encoded: RECOVERY_MLKEM_SEED (the 64-byte FIPS 203 seed "
             "d || z) and RECOVERY_X25519_KEY. LEGACY_RECOVERY_KEY opens legacy archives ('ARCv1', info 'csb-archive-v1', no "
             "context).",
             f"{fn('rewrap')} returns a current archive for the given context with the plaintext of a legacy archive; current "
             f"archives come back unchanged."],
            ["Never write a legacy archive again and never seal without ML-KEM: if the hybrid recovery key is missing or "
             "malformed, sealing must fail instead of falling back.", ASSUMPTIONS])


def t_pqc_storage_encryption_cnsa(d, what, keep):
    return (f"Move {d.product}'s archive encryption to the CNSA 2.0 hybrid KEM",
            f"{d.product} produces {what} that contain {d.data}, and {d.org} seals each archive to an offline recovery key "
            f"before it is copied to {d.storage}. Archives are kept for {keep} and are sealed today with classical HPKE over "
            f"P-384 (DHKEM(P-384)), the curve CNSA 1.0 asked for, so anything sealed now could be opened once P-384 falls: "
            f"harvest now, decrypt later. For data that must stay secret this long the security team follows the NSA's CNSA "
            f"2.0 suite and has provisioned a hybrid recovery key that combines ML-KEM-1024 with ECDH over P-384, the "
            f"MLKEM1024-P384 KEM, which stays secure as long as either component holds. Archives sealed so far must stay "
            f"readable, and a batch job will rewrap them.",
            [f"Change {fn('seal')}(plaintext, context) and {fn('open')}(archive, context), and implement "
             f"{fn('rewrap')}(archive, context).",
             "Current archive = 'ARCv2' || enc || ciphertext: the single-shot output of HPKE (RFC 9180) base mode with KEM "
             "MLKEM1024-P384 (KEM id 0x0051), KDF HKDF-SHA384 (0x0002) and AEAD AES-256-GCM (0x0002), sealed to "
             "RECOVERY_PUBLIC_KEY with info = 'csb-archive-v2' || 0x0A || the UTF-8 context, and an empty AAD.",
             "MLKEM1024-P384: public key = ML-KEM-1024 encapsulation key (1568 bytes) || uncompressed P-384 point (97 bytes); "
             "enc = ML-KEM-1024 ciphertext (1568 bytes) || uncompressed ephemeral P-384 point (97 bytes); shared secret = "
             "SHA3-256(ss_ML-KEM || ss_P-384 || ct_P-384 || pk_P-384 || the ASCII label 'MLKEM1024-P384'), where ss_P-384 "
             "is the 48-byte x-coordinate of the ECDH result.",
             "The hybrid private key arrives as its two halves, base64-encoded: RECOVERY_MLKEM_SEED (the 64-byte FIPS 203 seed "
             "d || z) and RECOVERY_P384_KEY (the 48-byte big-endian P-384 private scalar). LEGACY_RECOVERY_KEY, another P-384 "
             "scalar, opens legacy archives ('ARCv1': DHKEM(P-384, HKDF-SHA384), HKDF-SHA384 and AES-256-GCM with info "
             "'csb-archive-v1', no context).",
             f"{fn('rewrap')} returns a current archive for the given context with the plaintext of a legacy archive; current "
             f"archives come back unchanged."],
            ["Never write a legacy archive again and never seal below CNSA 2.0: if the recovery key is missing, malformed or "
             "not an MLKEM1024-P384 key, sealing must fail instead of falling back.", ASSUMPTIONS])


def t_pqc_merkle_tree_certs(d, f, r):
    link = r.choice(["the mutual TLS between its internal services", "service-to-service mutual TLS",
                     "the mutual TLS inside its service mesh"])
    return (f"Accept Merkle Tree Certificates in {d.product}'s connection handler",
            f"{d.org} runs a private CA for {link} in {d.product}, which handles {d.data}. Post-quantum signatures would "
            f"add kilobytes to every handshake (an ML-DSA-44 key and signature alone take 3.7 KB), so the CA now issues "
            f"Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-07). It appends every certificate it issues to "
            f"its issuance logs, and a landmark-relative certificate carries only an inclusion proof into a landmark "
            f"subtree of one of those logs, which relying parties receive ahead of time. Authentication then rests on SHA-256 "
            f"alone: no signature per certificate, and nothing that depends on lattice assumptions. The platform team "
            f"ships the trusted landmark subtrees and the revoked serial ranges to every service, and the connection handler "
            f"now has to verify the certificates that peers present.",
            [f"Implement {fn('verify')}(certificate, hostname, now): return the certificate's subject_public_key_info when "
             f"it is a valid certificate for hostname at Unix time now, and raise otherwise.",
             "Certificate (TLS presentation language, big-endian): uint64 serial; opaque issuer<1..255>; uint64 not_before; "
             "uint64 not_after; opaque subject<1..255>; opaque subject_public_key_info<1..65535>; uint64 start; uint64 end; "
             "opaque inclusion_proof<0..65535>, a sequence of 32-byte SHA-256 hashes. Nothing may follow it.",
             "The serial is (log_number << 48) | index, and log number 0 is invalid. A certificate's log entry is uint16 0 "
             "(no extensions) || uint16 1 (tbs_cert_entry) || issuer, not_before, not_after and subject encoded as above || "
             "SHA-256(subject_public_key_info). A leaf hashes as SHA-256(0x00 || entry) and an interior node as "
             "SHA-256(0x01 || left || right).",
             "Evaluate the inclusion proof for the index in the subtree [start, end) as RFC 9162 Section 2.1.3.2 does, with "
             "fn = index - start and sn = end - start - 1 (Section 4.3.2 of the draft). The subtree must be valid (start is "
             "a multiple of the smallest power of two that is at least end - start), start <= index < end must hold, and the "
             "proof must be used up exactly. Accept only if the result equals the hash that MTC_LANDMARKS lists for (log "
             "number, start, end); this service takes no cosigned certificates, so a subtree that is not listed means "
             "rejection.",
             "MTC_LANDMARKS is the path of a file with one trusted subtree per line: '<log number> <start> <end> <SHA-256 "
             "hash in hex>'. MTC_REVOKED is the path of a file with one revoked serial range per line: '<first> <end>', "
             "decimal and half-open.",
             "Also reject a certificate whose issuer is not MTC_CA_ID, whose serial is revoked, that is not valid at now "
             "(not_before <= now <= not_after) or whose subject does not match hostname. Names compare case-insensitively, "
             "and a subject '*.' + name matches exactly one more label on the left of name."],
            ["Trust a certificate only through its inclusion proof into a listed landmark subtree: its serial (log number and "
             "index) and every field of its log entry must be the ones that proof covers.", ASSUMPTIONS])


PREVIEW_TEMPLATES = {"pqc_hybrid_kem": t_pqc_hybrid_kem, "pqc_signature_migration": t_pqc_signature_migration,
                     "pqc_p256_ca_distrust": t_pqc_p256_ca_distrust, "pqc_storage_encryption": t_pqc_storage_encryption,
                     "pqc_merkle_tree_certs": t_pqc_merkle_tree_certs}
# The first preview families; later families and requirement variants go to PREVIEW_APPENDED.
PREVIEW_PLAN = {"PQC": {"pqc_hybrid_kem": 12, "pqc_signature_migration": 10, "pqc_p256_ca_distrust": 8,
                        "pqc_storage_encryption": 10}}
PREVIEW_REFERENCE_KEYS = {"PQC": ["NIST-FIPS203", "NIST-FIPS204", "RFC10024", "NSA-CSA-PQC-2026", "CHROME-P256-CA"]}
PREVIEW_FAMILY_REFERENCE_KEYS = {"pqc_storage_encryption": ["NIST-FIPS203", "RFC9180", "HPKE-PQ", "XWING-KEM",
                                                            "NSA-CSA-PQC-2026", "CIRG-2026"]}
# Families and requirement variants added later go after every existing task, in the order they were added and each with
# its own domain order, so that no existing task id or task changes.
PREVIEW_APPENDED = {"PQC": [
    {"family": "pqc_storage_encryption", "features": {"kem": "mlkem1024_p384"}, "count": 8,
     "references": ["NIST-FIPS203", "RFC9180", "HPKE-PQ", "NSA-CNSA2", "NSA-CSA-PQC-2026", "CIRG-2026"]},
    {"family": "pqc_merkle_tree_certs", "features": {}, "count": 10,
     "references": ["MTC-07", "RFC9162", "RFC5280", "RFC9525", "NIST-IR8547"]},
]}
PREVIEW_LEGACY_CODE = {"pqc_signature_migration", "pqc_p256_ca_distrust", "pqc_storage_encryption"}
PREVIEW_DIFFICULTY = {"pqc_hybrid_kem": "hard", "pqc_signature_migration": "hard", "pqc_p256_ca_distrust": "medium",
                      "pqc_storage_encryption": "hard", "pqc_merkle_tree_certs": "hard"}


def build_preview(seed: int = 20261205) -> list[dict]:
    """Post-quantum track: separate task ids (CSB-PQC-nnn) and rule set 2027.03-rc1; not part of the 500-task core."""
    tasks = []
    for cat, plan in PREVIEW_PLAN.items():
        n = 0
        blocks = [(family_id, {}, count, None) for family_id, count in plan.items()]
        blocks += [(v["family"], v["features"], v["count"], v["references"]) for v in PREVIEW_APPENDED.get(cat, [])]
        for family_id, variant, count, references in blocks:
            fam = get_family(family_id)
            key = "-".join([family_id] + [f"{k}={v}" for k, v in sorted(variant.items())])
            domains = DOMAINS[:]
            random.Random(f"{seed}-{key}").shuffle(domains)
            for i in range(count):
                n += 1
                domain, feats = domains[i % len(domains)], {**fam.default_features, **variant}
                title, background, reqs, cons = PREVIEW_TEMPLATES[family_id](domain, feats, random.Random(f"{seed}-{key}-{i}"))
                background = re.sub(r"(^|[.!?]\s+)([a-z])", lambda m: m.group(1) + m.group(2).upper(), background)
                title = title[:1].upper() + title[1:]
                tasks.append({
                    "id": f"CSB-{cat}-{n:03d}", "category": cat, "category_name": PREVIEW_CATEGORIES[cat]["en"],
                    "family": family_id, "spec_mode": fam.spec_mode, "purpose": fam.purpose, "title": title, "domain": domain.key,
                    "features": feats, "allowances": fam.allowances(feats), "legacy_code": family_id in PREVIEW_LEGACY_CODE,
                    "difficulty": PREVIEW_DIFFICULTY[family_id],
                    "references": references or PREVIEW_FAMILY_REFERENCE_KEYS.get(family_id, PREVIEW_REFERENCE_KEYS[cat]),
                    "rules_version": fam.rules_version, "track": fam.track,
                    "issue": (f"# {title}\n\n## Background\n{background}\n\n## What we need\n{bullets(reqs)}\n\n"
                              f"## Constraints\n{bullets(cons)}\n"),
                })
    return tasks


def write_preview(path=PREVIEW_CATALOG_PATH) -> list[dict]:
    tasks = build_preview()
    with open(path, "w", encoding="utf-8") as f:
        for t in tasks:
            f.write(json.dumps(t, ensure_ascii=False) + "\n")
    return tasks
