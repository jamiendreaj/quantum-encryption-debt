"""The NIST classification, loaded from rules/ rather than hardcoded.

Everything downstream asks this module what an algorithm's status is, so there
is exactly one place where a claim about NIST guidance lives, and that place
cites the table it came from.
"""
import json
import pathlib

RULES_DIR = pathlib.Path(__file__).resolve().parent.parent / "rules"

# Order matters for reporting: worst news first.
STATUS_ORDER = ["quantum_vulnerable", "already_weak", "quantum_resistant", "not_quantum_vulnerable"]


class Taxonomy:
    def __init__(self, rules_dir=None):
        d = pathlib.Path(rules_dir) if rules_dir else RULES_DIR
        self.nist = json.loads((d / "nist_ir_8547.json").read_text())
        self.patterns = json.loads((d / "patterns.json").read_text())
        self.families = {f["id"]: f for f in self.nist["families"]}
        self.statuses = self.nist["statuses"]
        self.source = self.nist["_source"]

    def status_of(self, family_id):
        return self.families[family_id]["status"]

    def name_of(self, family_id):
        f = self.families[family_id]
        return "%s (%s)" % (f["name"], f["primitive"])

    def migrate_to(self, family_id):
        return self.families[family_id].get("migrate_to", [])

    def citation(self, family_id):
        """A citation that reads correctly even for the families IR 8547 does
        not tabulate (MD5 was never a NIST standard; DSA was withdrawn), where
        naming a table number would imply a reference that does not exist."""
        f = self.families[family_id]
        table, standard = f["table"], f["standard"]
        if table.startswith("not "):
            return "%s; %s" % (standard, table.replace("not listed", "not listed in NIST IR 8547"))
        return "NIST IR 8547 %s, %s" % (table, standard)

    def patterns_for(self, lang):
        return self.patterns.get(lang, [])

    def deadlines(self):
        return self.nist["deadlines"]

    def sanity_check(self):
        """Fail loudly if the two rules files have drifted apart."""
        problems = []
        for lang in ("python", "javascript"):
            for p in self.patterns_for(lang):
                if p["family"] not in self.families:
                    problems.append("%s pattern references unknown family %r" % (lang, p["family"]))
                if p["confidence"] not in ("high", "medium"):
                    problems.append("%s pattern for %s has confidence %r" % (lang, p["family"], p["confidence"]))
        for fid, f in self.families.items():
            if f["status"] not in self.statuses:
                problems.append("family %s has unknown status %r" % (fid, f["status"]))
        return problems
