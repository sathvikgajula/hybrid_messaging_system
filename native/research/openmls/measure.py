"""Local synthetic groups only. stdout: per-process counters, never MLS objects."""
import os
import subprocess
import sys
import tempfile

print("sample,leaves,key_packages_bytes,add_commit_bytes,welcome_bytes,app_bytes,"
      "remove_commit_bytes,prepare_us,add_join_receive_us,remove_us,user_s,system_s,maxrss_bytes", flush=True)
for n in (32, 100, 500, 1000):
    for sample in range(3):
        with tempfile.TemporaryFile() as output:
            with subprocess.Popen([sys.argv[1], str(n)], stdout=output) as p:
                _, status, usage = os.wait4(p.pid, 0)
                p.returncode = os.waitstatus_to_exitcode(status)
                if p.returncode:
                    raise SystemExit(f"trial {n}/{sample} exited {p.returncode}")
            output.seek(0)
            fields = list(map(int, output.read().strip().split(b",")))
        if len(fields) != 9 or fields[0] != n:
            raise SystemExit("invalid trial output")
        rss = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
        print(sample, *fields, usage.ru_utime, usage.ru_stime, rss, sep=",", flush=True)
