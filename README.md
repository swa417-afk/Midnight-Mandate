# SWD-SIP — authenticated verifier continuity candidate
Project owner and engineering direction: Sierra Warren / Sierra Warren Developments.
AI-assisted implementation, integration and tests. ML-DSA is NIST FIPS 204, implemented via the version-pinned Cryptography/OpenSSL provider; no claim of original cryptographic primitive. The recovered seven-state VCP model and existing SIP source are preserved byte-for-byte; the new adapter and its tests extend the existing candidate. No external Cardano, Nightstream, NIGHTGATE or Quantova code is incorporated.

Development candidate only; not merged into Mandate, not production-qualified. 82/82 local tests verified twice in the original package; 20-unit reference obligation preserved across a synthetic verifier cutover. Proof verdicts, authority provisioning, and successor assessments are fixture-only. No native Midnight execution, actual proof verification, distributed durability, production policy, or independent security audit. No economic release or redispatch authorization. Original audit logs and evidence remain in the separately retained source package.

Run in an isolated Python environment:
```sh
cd candidate
python -m pip install -r requirements-continuity.txt
python -B -m unittest discover -s tests -v
```
The baseline directory is required for inherited compatibility tests. The export contains the original unmodified source and test files, not the original evidence archive.

Source package: `SWD-SIP-VCP-Authenticated-Durable-Transition-Candidate-2026-12-31.zip`  
SHA-256: `1a5ba526c16b84c3f89d253fb48535af7aa12ac3b6ae6ca7b434a9071799e99f`
