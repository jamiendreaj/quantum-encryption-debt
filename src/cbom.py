"""Emit findings as a CycloneDX 1.6 Cryptographic Bill of Materials.

Why a standard format and not our own: a CBOM is the artefact an auditor or a
federal programme actually asks for, and CycloneDX 1.6 (April 2024) is the
schema that added cryptographic assets. The schema is vendored in schema/ and
the test suite validates real output against it, so "emits CycloneDX 1.6" is a
checked claim rather than a README sentence.

Field vocabularies below come from the schema itself, not from memory:
https://cyclonedx.org/schema/bom-1.6.schema.json
"""
import datetime
import hashlib
import json
import pathlib
import uuid

SCHEMA_PATH = pathlib.Path(__file__).resolve().parent.parent / "schema" / "cyclonedx-bom-1.6.schema.json"

# family id -> algorithmProperties.primitive, from the schema's own enum:
# drbg, mac, block-cipher, stream-cipher, signature, hash, pke, xof, kdf,
# key-agree, kem, ae, combiner, other
PRIMITIVE = {
    "rsa-sig": "signature",
    "ecdsa": "signature",
    "eddsa": "signature",
    "dsa": "signature",
    "ml-dsa": "signature",
    "slh-dsa": "signature",
    "hash-based-sig": "signature",
    "rsa-keyest": "pke",       # RSA key transport is public-key encryption
    "ffdh": "key-agree",
    "ecdh": "key-agree",
    "ml-kem": "kem",
    "aes": "block-cipher",
    "sha2": "hash",
    "sha3": "hash",
    "sha1": "hash",
    "md5": "hash",
}

# cryptoFunctions enum: generate, keygen, encrypt, decrypt, digest, tag,
# keyderive, sign, verify, encapsulate, decapsulate, other, unknown
FUNCTIONS = {
    "signature": ["keygen", "sign", "verify"],
    "pke": ["keygen", "encrypt", "decrypt"],
    "key-agree": ["keygen", "keyderive"],
    "kem": ["keygen", "encapsulate", "decapsulate"],
    "hash": ["digest"],
    "block-cipher": ["encrypt", "decrypt"],
}


def _security_level(taxonomy, family_id):
    """nistQuantumSecurityLevel, where we can state it honestly.

    The schema defines 0 as 'none of the categories are met', which is exactly
    the case for the quantum-vulnerable public-key families and for the broken
    hashes. For AES, SHA-2 and the post-quantum families the category depends
    on the parameter set (AES-128 is category 1, AES-256 is 5), and a text
    scan does not reliably recover the parameter set, so the field is omitted
    rather than guessed. An omitted field is honest; a wrong integer is not.
    """
    status = taxonomy.status_of(family_id)
    if status in ("quantum_vulnerable", "already_weak"):
        return 0
    return None


def build(findings, taxonomy, root, tool_version):
    """One component per algorithm family found, with every hit as evidence."""
    by_family = {}
    for f in findings:
        by_family.setdefault(f.family, []).append(f)

    components = []
    for family_id in sorted(by_family, key=lambda fid: (taxonomy.status_of(fid), fid)):
        hits = by_family[family_id]
        fam = taxonomy.families[family_id]
        primitive = PRIMITIVE[family_id]

        algo = {
            "primitive": primitive,
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "generic",
            "cryptoFunctions": FUNCTIONS[primitive],
        }
        level = _security_level(taxonomy, family_id)
        if level is not None:
            algo["nistQuantumSecurityLevel"] = level

        occurrences = [
            {"location": "%s:%d" % (h.path, h.line)}
            for h in sorted(hits, key=lambda h: (h.path, h.line))
        ]

        # A stable bom-ref, so two scans of the same repo produce diffable BOMs.
        ref = "crypto/%s/%s" % (primitive, family_id)

        components.append({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": fam["name"],
            "description": "%s. %s Source: %s." % (
                taxonomy.statuses[fam["status"]]["label"],
                taxonomy.statuses[fam["status"]]["transition"],
                taxonomy.citation(family_id),
            ),
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": algo,
            },
            "evidence": {"occurrences": occurrences},
        })

    root_name = pathlib.Path(root).resolve().name
    # Deterministic serial number: the same repo and the same findings give the
    # same BOM, so a diff between two runs shows migration progress and not noise.
    digest = hashlib.sha256(
        (root_name + "|" + json.dumps([c["bom-ref"] for c in components], sort_keys=True)).encode()
    ).digest()[:16]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.UUID(bytes=digest, version=4),
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "quantum-encryption-debt",
                    "version": tool_version,
                }]
            },
            "component": {
                "type": "application",
                "bom-ref": "scanned-root",
                "name": root_name,
            },
            "properties": [
                {"name": "quantum-encryption-debt:classification-source", "value": taxonomy.source["document"]},
                {"name": "quantum-encryption-debt:classification-status", "value": "%s, %s" % (
                    taxonomy.source["status"], taxonomy.source["date_published"])},
                {"name": "quantum-encryption-debt:classification-url", "value": taxonomy.source["landing_page"]},
            ],
        },
        "components": components,
    }


def validate(bom):
    """Validate against the vendored CycloneDX 1.6 schema. Returns [] if clean."""
    import jsonschema
    schema = json.loads(SCHEMA_PATH.read_text())
    validator = jsonschema.Draft7Validator(schema)
    return ["%s: %s" % ("/".join(str(p) for p in e.absolute_path) or "<root>", e.message)
            for e in validator.iter_errors(bom)]
