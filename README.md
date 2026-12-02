# REA encrypted batch runner

Finite static Android and Electron package investigations using REA 7.0.0, Node 24.22.1 and the checksum-verified JADX 0.8.0 bridge on standard GitHub-hosted Ubuntu runners.

Inputs are authenticated encrypted release assets. Evidence is encrypted before artifact upload. The archive key is a repository Actions secret. Dependency caches contain tools only. Target applications are never executed; embedded credentials are never used against services.

Dispatch `analyze.yml` with `redreader`, `beeper-android` or `beeper-desktop`. Each call records its exit code and separate Evidence/error files. Download and decrypt the result locally using `scripts/crypt-bundle.py` with `REA_ARCHIVE_KEY` supplied through the environment.

Hosted jobs are finite. They do not expose a persistent interactive MCP connection or attach to a user's desktop. Tool versions and action revisions are pinned in the workflow.
