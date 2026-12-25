"""Local SOC console for archived captures and a real JSONL collector feed."""

import argparse
import json
from collections import deque
from os import fstat
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Condition, Event, Thread
from time import monotonic
from zipfile import BadZipFile, ZipFile

from attack_search import AttackCatalog, DEFAULT_CATALOG
from live_analysis import LiveAnalysis, utcnow
from normalize_logs import RAW_DIR, normalize

WEB = Path(__file__).with_name("live_ui")
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/console.css": ("console.css", "text/css; charset=utf-8"),
    "/console.js": ("console.js", "text/javascript; charset=utf-8"),
}
BATCH_SIZE = 160
FOLLOW_INTERVAL = 0.35


def decode_record(raw, source, member, line, generation=1):
    try:
        record = json.loads(raw)
        if isinstance(record, dict):
            event = normalize(record, source, member, line)
            if event["event_id"].isdigit() and all(
                event[field] is None or isinstance(event[field], str) for field in ("channel", "hostname")
            ):
                if generation > 1:
                    event["evidence_ref"] = f"{source.name} [segment {generation}]:{line}"
                return event
    except (UnicodeDecodeError, ValueError, OverflowError):
        pass
    return None


def archive_records(source):
    if source.suffix.casefold() != ".zip":
        with source.open("rb") as stream:
            for line, raw in enumerate(stream, 1):
                if raw.strip():
                    yield decode_record(raw, source, None, line)
        return
    with ZipFile(source) as archive:
        for member in archive.namelist():
            if member.lower().endswith((".json", ".jsonl")):
                with archive.open(member) as stream:
                    for line, raw in enumerate(stream, 1):
                        if raw.strip():
                            yield decode_record(raw, source, member, line)


class Tail:
    def __init__(self, source):
        self.source = source
        self.identity = None
        self.offset = 0
        self.line = 0
        self.generation = 1

    def read(self):
        try:
            stream = self.source.open("rb")
        except FileNotFoundError:
            return None, False
        with stream:
            stat = fstat(stream.fileno())
            identity = (stat.st_dev, stat.st_ino)
            rotated = self.identity is not None and (identity != self.identity or stat.st_size < self.offset)
            if rotated:
                self.offset = self.line = 0
                self.generation += 1
            self.identity = identity
            stream.seek(self.offset)
            records = []
            for _ in range(BATCH_SIZE):
                raw = stream.readline()
                if not raw.endswith(b"\n"):
                    break  # A writer can still be appending to this line.
                self.line += 1
                self.offset = stream.tell()
                if raw.strip():
                    records.append(decode_record(raw, self.source, None, self.line, self.generation))
            return records, rotated


class Console:
    def __init__(self, archives, live_source, catalog_path, rate, authorized_refs):
        self.archives = dict(enumerate(archives, 1))
        self.live_source = live_source
        self.rate = rate
        self.authorized_refs = authorized_refs
        try:
            self.catalog = AttackCatalog(json.loads(catalog_path.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError, TypeError):
            self.catalog = None
        self.configuration = {
            "archives": [{"id": index, "name": path.name} for index, path in self.archives.items()],
            "live_source": live_source.name if live_source else None,
            "catalog": {
                "available": self.catalog is not None,
                "version": self.catalog.version if self.catalog else None,
            },
            "archive_rate": rate,
        }
        self.changed = Condition()
        self.cancel = Event()
        self.worker = None
        self.revision = 0
        self.run_number = 0
        self.state = {
            **LiveAnalysis().view(), "phase": "idle", "mode": None, "source": None,
            "message": "Choisissez une source pour commencer.", "run": 0, "steps": [],
            "configuration": self.configuration,
        }

    def start(self, mode, source_id):
        if mode == "live":
            if self.live_source is None:
                raise ValueError("Aucun fichier de suivi n’a été configuré.")
            sources = [self.live_source]
        elif mode == "archive":
            if source_id == "all":
                sources = list(self.archives.values())
            elif type(source_id) is int and source_id in self.archives:
                sources = [self.archives[source_id]]
            else:
                raise ValueError("Capture inconnue.")
            if not sources:
                raise ValueError("Aucune capture disponible.")
        else:
            raise ValueError("Mode inconnu.")
        with self.changed:
            if self.worker and self.worker.is_alive():
                raise ValueError("Une analyse est déjà en cours.")
            self.cancel.clear()
            self.run_number += 1
            self.worker = Thread(target=self.run, args=(mode, sources), daemon=True)
            self.worker.start()

    def run(self, mode, sources):
        analysis = LiveAnalysis(self.catalog, self.authorized_refs)
        steps = deque(maxlen=8)
        current_source = sources[0].name

        def publish(phase, message, step=None):
            if step:
                steps.appendleft({"time": utcnow(), "text": step})
            view = analysis.view()
            with self.changed:
                self.state = {
                    **view, "configuration": self.configuration,
                    "phase": phase, "mode": mode, "source": current_source,
                    "message": message, "run": self.run_number, "steps": list(steps),
                }
                self.revision += 1
                self.changed.notify_all()

        def process(records):
            valid = [record for record in records if record is not None]
            analysis.add(valid, len(records) - len(valid))

        try:
            if mode == "archive":
                for source in sources:
                    if self.cancel.is_set():
                        break
                    current_source = source.name
                    publish("reading", "Lecture et triage de la capture.", "Ouverture de " + source.name)
                    records = []
                    batch_started = monotonic()
                    for record in archive_records(source):
                        if self.cancel.is_set():
                            break
                        records.append(record)
                        if len(records) >= BATCH_SIZE:
                            process(records)
                            publish("reading", "Lecture et triage de la capture.")
                            if self.rate:
                                self.cancel.wait(max(0, len(records) / self.rate - (monotonic() - batch_started)))
                            batch_started = monotonic()
                            records = []
                    if records:
                        process(records)
                    if not self.cancel.is_set():
                        publish("reading", "Capture traitée.", "Fin de lecture de " + source.name)
                if not self.cancel.is_set():
                    publish("complete", "Analyse terminée. Les dossiers restent consultables.", "Fin du traitement des captures")
            else:
                tail = Tail(sources[0])
                last_phase = None
                while not self.cancel.is_set():
                    records, rotated = tail.read()
                    phase = "waiting" if records is None else "listening"
                    if records:
                        process(records)
                    if phase != last_phase or records or rotated:
                        message = (
                            "Fichier absent. En attente du collecteur." if records is None
                            else "Fichier suivi. Les nouvelles lignes sont analysées à leur arrivée."
                        )
                        step = "Rotation ou réinitialisation du fichier" if rotated else message if phase != last_phase else None
                        publish(phase, message, step)
                    last_phase = phase
                    self.cancel.wait(0 if records and len(records) >= BATCH_SIZE else FOLLOW_INTERVAL)
            if self.cancel.is_set():
                publish("stopped", "Lecture arrêtée. Les dossiers restent consultables.", "Arrêt de la lecture")
        except (OSError, BadZipFile, ValueError) as error:
            publish("error", f"Lecture interrompue · {type(error).__name__}. Vérifiez la source.", "Erreur de lecture")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def allowed_host(self):
        port = self.server.server_port
        return self.headers.get("Host") in {f"localhost:{port}", f"127.0.0.1:{port}"}

    def send_bytes(self, status, content, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, status, payload):
        self.send_bytes(status, json.dumps(payload, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def do_GET(self):
        if not self.allowed_host():
            self.send_error(403)
            return
        if self.path in FILES:
            name, content_type = FILES[self.path]
            self.send_bytes(200, (WEB / name).read_bytes(), content_type)
        elif self.path == "/api/stream":
            self.stream()
        elif self.path == "/api/state":
            with self.server.console.changed:
                state = self.server.console.state
            self.send_json(200, state)
        else:
            self.send_error(404)

    def do_POST(self):
        if (
            not self.allowed_host()
            or self.headers.get("Origin") != f"http://{self.headers.get('Host')}"
            or self.headers.get_content_type() != "application/json"
        ):
            self.close_connection = True
            self.send_error(403)
            return
        if self.path not in {"/api/run", "/api/stop"}:
            self.close_connection = True
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 1 <= size <= 4096:
                self.close_connection = True
                raise ValueError("Requête invalide.")
            request = json.loads(self.rfile.read(size))
            if not isinstance(request, dict):
                raise ValueError("Requête invalide.")
            if self.path == "/api/run":
                self.server.console.start(request.get("mode"), request.get("source"))
            else:
                self.server.console.cancel.set()
        except (UnicodeDecodeError, ValueError) as error:
            self.send_json(400, {"error": str(error)})
        else:
            self.send_json(202, {"ok": True})

    def stream(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        console = self.server.console
        revision = -1
        try:
            while True:
                with console.changed:
                    console.changed.wait_for(lambda: console.revision != revision, timeout=8)
                    state = console.state if console.revision != revision else None
                    revision = console.revision
                wire = f"data: {json.dumps(state, ensure_ascii=False)}\n\n" if state else ": heartbeat\n\n"
                self.wfile.write(wire.encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, format, *args):
        return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--archive-dir", type=Path, default=RAW_DIR)
    parser.add_argument("--capture", type=Path, action="append", default=[], help="Ajouter une capture ZIP ou JSONL.")
    parser.add_argument("--live-jsonl", type=Path, help="Fichier alimenté par votre collecteur.")
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--archive-rate", type=int, default=800, help="Cadence historique en lignes/s, 0 = illimitée.")
    parser.add_argument("--authorized-ref", action="append", default=[])
    args = parser.parse_args()
    if args.archive_rate < 0:
        parser.error("--archive-rate doit être positif ou nul.")
    archives = list(dict.fromkeys([*sorted(args.archive_dir.glob("*.zip")), *args.capture]))
    if len({path.stem for path in archives}) != len(archives):
        parser.error("Les captures doivent avoir des noms distincts.")
    console = Console(archives, args.live_jsonl, args.catalog, args.archive_rate, args.authorized_ref)
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.console = console
        print(f"Console SOC · http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            console.cancel.set()


if __name__ == "__main__":
    main()
