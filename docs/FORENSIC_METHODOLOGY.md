# Forensic Methodology & Limitations

ForensiX records **observations** with reproducible steps. It does not manufacture conclusions.

- **Evidence preservation.** Originals are opened read-only, never executed, renamed or overwritten. Analysis runs on vault copies. Reports/derivatives are stored separately. Hashes are taken before and after copying and on re-verification.
- **File-level acquisition.** Import copies files through the OS. This is **not** a bit-for-bit forensic disk image: no slack space, deleted data, raw sectors, partition metadata or complete filesystem attributes are captured. `shutil.copystat`-equivalent preservation is best-effort only.
- **Hashing.** SHA-256 (and optional SHA-512) support integrity statements of the form "these two observed byte sequences are identical". MD5/SHA-1 are legacy-comparison only. Hashes do not prove origin, ownership, authorship or a complete history, and a changed-during-read file is flagged rather than trusted.
- **Signatures.** Identification compares magic bytes with a documented, deliberately small table (plus ZIP-container inspection and text heuristics). Extension/MIME mismatches are warnings to investigate, not verdicts. Unknown ≠ safe.
- **Metadata.** EXIF, PDF and Office properties, and email headers are self-reported and editable. Extractors are read-only and never run macros/scripts/actions. GPS data is sensitive — review before export. No analyst should infer identity from metadata fields alone.
- **Timestamps.** Stored normalised to UTC; original strings and quality (aware / naive / date-only) are preserved. Naive values are **never** assigned an invented timezone. Filesystem semantics differ by OS (Windows creation vs Unix ctime). Regex-found log timestamps are Low-confidence patterns, not verified event times.
- **Chain of custody.** Each event hash covers canonical JSON of its fields plus the previous hash, making later tampering detectable. A local SQLite database and app code can still be altered by an administrator — the chain is tamper-evident, not immutable, and not legal proof.
- **Duplicates.** Identical SHA-256 ⇒ identical bytes, not identical provenance; identical filenames prove nothing. Duplicates are reported, never deleted automatically.
- **Reporting.** Reports separate automated findings from analyst notes/hypotheses/conclusions, list analysis failures, and carry the disclaimer that the report documents ForensiX observations and is not by itself proof of authenticity or admissibility.

Handle only evidence you are authorised to examine, and corroborate tool observations with independent methods for any consequential decision.
