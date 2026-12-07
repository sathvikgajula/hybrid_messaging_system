"""Warm synthetic 2 KiB outbox appends: native increment vs V1 whole-keyfile save."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import keyfile
import pq_client
import pq_identity


def main(executable):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        vault = root/"vault"
        subprocess.run([executable, "init", vault], check=True)
        native = subprocess.check_output([executable, "bench", vault], text=True)
        print("backend,existing_entries,elapsed_ns")
        for line in native.splitlines():
            print("native," + line)
        keys = pq_client.serialize_keys_for_keyfile(pq_identity.generate_pq_identity())
        file = str(root/"test.key")
        outbox = {}
        state = dict(seen=[], rejected=[], chats={}, tofu={}, pending_outbox=outbox, pending_membership={})
        session = keyfile.save_keyfile(file, "benchalice", keys, "synthetic-only", state)
        for i in range(1100):
            outbox[f"dm:bench:{i}"] = {"to": "benchbob", "payload": {"blob": "x"*2048, "n": i}, "ts": 0}
            # Seed the V1 history in one save, then time only warm updates.
            if i >= 999:
                start = time.perf_counter_ns()
                session = keyfile.save_keyfile(file, "benchalice", keys, "synthetic-only", state, session=session)
                elapsed = time.perf_counter_ns() - start
                if i >= 1000:
                    print(f"v1,{i},{elapsed}")


if __name__ == "__main__":
    main(sys.argv[1])
