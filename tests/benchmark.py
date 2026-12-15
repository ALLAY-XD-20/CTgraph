"""Performance benchmark for TIME-SWAP .CTgraph encryption, verification, and recovery."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import tracemalloc
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))

from timeswap_ctgraph.container import CreateContainerOptions, create_container, inspect_container
from timeswap_ctgraph.erasure import ErasureConfig
from timeswap_ctgraph.openssl_backend import CipherAlgorithm, generate_identity_keypair
from timeswap_ctgraph.recovery import recover_container


def run_benchmarks() -> dict:
    results = {}
    pub, priv = generate_identity_keypair("bench", include_rsa4096=False)
    payload_size = 4 * 1024 * 1024  # 4 MiB

    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        src = d / "bench_4mb.bin"
        src.write_bytes(os.urandom(payload_size))

        for cipher in (
            CipherAlgorithm.AES_256_GCM,
            CipherAlgorithm.ChaCha20_Poly1305 if hasattr(CipherAlgorithm, "ChaCha20_Poly1305") else CipherAlgorithm.CHACHA20_POLY1305,
            CipherAlgorithm.XCHACHA20_POLY1305,
        ):
            out = d / f"bench_{cipher.slug}.CTgraph"
            tracemalloc.start()
            t0 = time.perf_counter()
            create_container(
                out,
                [("bench_4mb.bin", src)],
                pub,
                priv,
                CreateContainerOptions(
                    cipher=cipher,
                    chunk_size=512 * 1024,
                    erasure=ErasureConfig(4, 2),
                ),
            )
            t_create = time.perf_counter() - t0
            _, peak_enc = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            t1 = time.perf_counter()
            rep = inspect_container(out, pub)
            assert rep["integrity_valid"]
            t_verify = time.perf_counter() - t1

            # Normal decrypt
            rec_dir = d / f"out_{cipher.slug}"
            t2 = time.perf_counter()
            rec = recover_container(out, rec_dir, priv, pub)
            assert rec.success
            t_dec = time.perf_counter() - t2

            # Erasure recovery with 1 missing chunk
            degraded = d / f"deg_{cipher.slug}.CTgraph"
            with zipfile.ZipFile(out, "r") as zin, zipfile.ZipFile(degraded, "w") as zout:
                for info in zin.infolist():
                    if info.filename.endswith("chunk_000001.bin"):
                        continue
                    zout.writestr(info, zin.read(info))
            t3 = time.perf_counter()
            rec_deg = recover_container(degraded, d / f"deg_out_{cipher.slug}", priv, pub)
            assert rec_deg.success
            t_rs_rec = time.perf_counter() - t3

            mb = payload_size / (1024 * 1024)
            results[cipher.slug] = {
                "payload_mib": mb,
                "create_secs": round(t_create, 4),
                "encrypt_mib_per_s": round(mb / t_create, 2),
                "verify_secs": round(t_verify, 4),
                "decrypt_secs": round(t_dec, 4),
                "decrypt_mib_per_s": round(mb / t_dec, 2),
                "rs_recovery_secs": round(t_rs_rec, 4),
                "peak_python_traced_mib": round(peak_enc / (1024 * 1024), 2),
            }
    return results


if __name__ == "__main__":
    print(json.dumps(run_benchmarks(), indent=2))
