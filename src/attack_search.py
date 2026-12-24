"""Search local MITRE ATT&CK STIX and enrich the SOC review queue."""

import argparse
import json
import re
import unicodedata
from pathlib import Path

from investigate_services import markdown_cell

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CATALOG = ROOT / "data/raw/mitre/enterprise-attack-19.1.json"
TECHNIQUE_ID = re.compile(r"T\d{4}(?:\.\d{3})?")
SIGNALS = {
    "lsass_access": (
        "LSASS Memory",
        "Le journal établit un droit de lecture mémoire sur LSASS. "
        "Une extraction d’identifiants reste à établir.",
    ),
    "service_installation": (
        "Windows Service",
        "Les journaux enregistrent l’installation d’un service Windows. "
        "Son démarrage et le caractère autorisé de l’action restent à vérifier.",
    ),
}


def tokens(text):
    folded = unicodedata.normalize("NFKD", text.casefold())
    plain = "".join(char for char in folded if not unicodedata.combining(char))
    return re.findall(r"[a-z0-9]+", plain)


class AttackCatalog:
    def __init__(self, bundle):
        if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
            raise ValueError("Le catalogue doit être un bundle STIX avec une liste d’objets.")
        self.techniques = {}
        self.version = None
        search_terms = {}
        for item in bundle["objects"]:
            if item.get("type") == "x-mitre-collection" and item.get("name") == "Enterprise ATT&CK":
                self.version = item.get("x_mitre_version")
            if item.get("type") != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
                continue
            reference = next((
                ref for ref in item.get("external_references", [])
                if ref.get("source_name") == "mitre-attack"
                and TECHNIQUE_ID.fullmatch(ref.get("external_id", ""))
            ), None)
            if reference is None:
                continue
            technique_id = reference["external_id"]
            self.techniques[technique_id] = {
                "id": technique_id,
                "name": item["name"],
                "url": "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/",
                "platforms": item.get("x_mitre_platforms", []),
                "tactics": sorted({
                    phase["phase_name"] for phase in item.get("kill_chain_phases", [])
                    if phase.get("kill_chain_name") == "mitre-attack"
                }),
            }
            title = tokens(item["name"])
            description = item.get("description", "")
            search_terms[technique_id] = (title, set(tokens(description)))
        if not self.techniques:
            raise ValueError("Aucune technique ATT&CK active dans le catalogue.")
        self.search_terms = search_terms

    def search(self, query, *, platform=None, limit=5):
        if limit < 1:
            raise ValueError("La limite doit être positive.")
        query_id = query.strip().upper()
        query_words = tokens(query)
        query_terms = set(query_words)
        if not query_terms:
            return []

        matches = []
        for technique_id, entry in self.techniques.items():
            if platform and all(value.casefold() != platform.casefold() for value in entry["platforms"]):
                continue
            if TECHNIQUE_ID.fullmatch(query_id):
                if query_id == technique_id:
                    return [entry]
                continue
            title, description = self.search_terms[technique_id]
            if not query_terms.issubset(set(title) | description):
                continue
            # Prefer title evidence and put an exact title before descriptive matches.
            score = 4 * len(query_terms.intersection(title)) + len(query_terms & description)
            matches.append((title != query_words, -score, technique_id))
        return [self.techniques[technique_id] for _, _, technique_id in sorted(matches)[:limit]]


def enrich_queue(catalog, queue, authorized_refs):
    results = []
    matched_authorizations = set()
    for alert in queue:
        candidates = []
        signal_refs = {
            trace["evidence_ref"] for trace in alert["evidence"] if trace["kind"] in SIGNALS
        }
        authorized = signal_refs & authorized_refs
        matched_authorizations.update(authorized)
        if not authorized:
            for kind, (query, basis) in SIGNALS.items():
                refs = [trace["evidence_ref"] for trace in alert["evidence"] if trace["kind"] == kind]
                if not refs:
                    continue
                hits = catalog.search(query, platform="Windows", limit=1)
                if hits and tokens(hits[0]["name"]) == tokens(query):
                    candidates.append({
                        **hits[0], "status": "candidate", "rationale": basis,
                        "evidence_refs": refs,
                    })

        results.append({
            **alert,
            "attack_status": (
                "authorized_activity" if authorized else "candidate" if candidates else "no_match"
            ),
            "authorization_refs": sorted(authorized),
            "attack_candidates": candidates,
        })
    unused_refs = authorized_refs - matched_authorizations
    if unused_refs:
        raise ValueError("Référence d’autorisation absente des signaux de la file : " + ", ".join(sorted(unused_refs)))
    return results


def render_report(result):
    lines = [
        "# Enrichissement MITRE ATT&CK", "",
        f"Catalogue Enterprise ATT&CK {result['catalog_version'] or 'version inconnue'}",
        "",
        "Les techniques candidates restent à examiner. Les références renvoient aux journaux sources.",
        "",
    ]
    for alert in result["alerts"]:
        host = markdown_cell(alert.get("hostname") or "Hôte inconnu")
        lines.extend([
            f"## {host} · {alert['priority']}", "", markdown_cell(alert["observation"]), "",
        ])
        if alert["authorization_refs"]:
            lines.append("Activité déclarée autorisée. Aucune hypothèse ATT&CK proposée.")
            lines.extend(f"- Autorisation renseignée pour `{markdown_cell(ref)}`" for ref in alert["authorization_refs"])
        elif not alert["attack_candidates"]:
            lines.append("Aucune technique suffisamment liée aux preuves prises en charge.")
        for candidate in alert["attack_candidates"]:
            name = markdown_cell(candidate["name"])
            lines.extend([
                f"**Candidate** [{candidate['id']} — {name}]({candidate['url']})",
                "", candidate["rationale"], "",
                *(f"- Preuve `{markdown_cell(ref)}`" for ref in candidate["evidence_refs"]),
            ])
        lines.append("")
    if not result["alerts"]:
        lines.append("Aucune alerte à enrichir.")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    commands = parser.add_subparsers(dest="command", required=True)
    search = commands.add_parser("search", help="Chercher une technique par ID ou mots-clés.")
    search.add_argument("query")
    search.add_argument("--platform")
    search.add_argument("--limit", type=int, default=5)
    enrich = commands.add_parser("enrich", help="Enrichir la file de triage.")
    enrich.add_argument("--queue", type=Path, default=ROOT / "data/reports/sprint4/triage_queue.json")
    enrich.add_argument("--authorized-ref", action="append", default=[])
    enrich.add_argument("--output-dir", type=Path, default=ROOT / "data/reports/sprint5")
    args = parser.parse_args()

    try:
        catalog = AttackCatalog(json.loads(args.catalog.read_text(encoding="utf-8")))
        if args.command == "search":
            print(json.dumps(catalog.search(args.query, platform=args.platform, limit=args.limit), ensure_ascii=False, indent=2))
            return
        queue = json.loads(args.queue.read_text(encoding="utf-8"))
        result = {
            "catalog_version": catalog.version,
            "indexed_techniques": len(catalog.techniques),
            "alerts": enrich_queue(catalog, queue, set(args.authorized_ref)),
        }
    except (OSError, ValueError) as error:
        parser.error(str(error))

    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "attack_enrichment.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    (args.output_dir / "attack_enrichment.md").write_text(render_report(result), encoding="utf-8")
    print(f"Alertes examinées : {len(result['alerts'])}")


if __name__ == "__main__":
    main()
