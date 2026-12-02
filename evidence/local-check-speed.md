# Local check speed evidence

This records the measurements and proofs behind the concurrent local check, the kubectl cache and the missing-image diagnostic.

## Goal

`npm ci --prefer-offline && npm run lint --offline && KUBERNETES_AXI_TEST_REQUIRE_NETNS=1 npm test --offline` must pass from a fresh worktree in under 15 minutes with the network isolation image kept and kubectl cached.

## Audit of the baseline (commit 63746bb)

- `package.json:38` ran one serial `sh -c` chain: metadata check, protobuf check, `scripts/verify.py`, `test/private-files.ts`, `test/b2.ts`, `test/transport.ts`, `test/verification-report.ts`, `test/package-contract.ts`.
- `scripts/check-binaries.ts:8-24` downloaded the pinned kubectl from its pinned URL whenever `vendor/` lacked it, with no cache, so every fresh worktree downloaded again.
- `scripts/netns.ts:64-65` ran `docker build` when the image was missing and surfaced only `docker exited with status 1` on failure.
- `test/b2.ts` runs 451 independent checks through `check`, each with its own temporary root, fake server and config.

## Constraint ladder

- Architecture: an independent-job runner with deterministic sharding replaces the serial chain (`scripts/run-tests.ts`, `test/b2.ts --shard`).
- Types and lint: `scripts/run-tests.ts` and `test/binary-cache.ts` are type-checked by `tsc -p tsconfig.tools.json` in `npm run lint`.
- Automated test: `test/binary-cache.ts` runs inside `npm test` and proves the cache rejects tampered files.
- Docs: this file and the README describe the cache, the runner and the shard flag.
- No agent instruction or human review rule is relied on.

## Baseline per-stage and per-test-file timings (fresh worktree of 63746bb, warm caches, one-minute load about 35)

| Step | Time |
|---|---|
| `npm ci --prefer-offline` | 5s |
| `npm run lint --offline` | 7s |
| `scripts/generate-metadata.ts --check` | 3s (48s with an empty Go build cache) |
| `scripts/generate-protobuf.ts --check` | 0s |
| `scripts/verify.py task B1.1` | 28s |
| `test/private-files.ts` | 0s |
| `test/b2.ts` (451 cases, about 0.5s each, no case over 11s) | 247s |
| `test/transport.ts` | 88s to 106s |
| `test/verification-report.ts` | 1s |
| `test/package-contract.ts` | 17s |

About 63 percent of the test stage is `test/b2.ts` and 25 percent is `test/transport.ts`.

## Exact check, fresh detached worktrees, `nice -n 5 timeout 20m`, `KUBERNETES_AXI_TEST_REQUIRE_NETNS=1`

Each run below is one execution of the exact check from a new detached worktree, with the one-minute load average read from `/proc/loadavg` every 2 seconds for the whole run and averaged.
The host is shared, so load comes from other jobs as well as from the check itself.

| Run | Isolation tier | Wall time | Mean one-minute load over the run |
|---|---|---|---|
| Before, 63746bb | `unshare` | 303s | 3.4 |
| After, f36eee9 | `unshare` | 189s | 11.7 |
| Before, 63746bb | Docker image `--network none` | 415s | 27.5 |
| After, f36eee9 | Docker image `--network none` | 241s | 32.5 |

The Docker tier runs put a failing `unshare` first on `PATH`, so `scripts/netns.ts` falls back to the retained image.
All four pass in under 15 minutes, and the after runs are faster even at higher mean load.
One further before run at mean load 26.7 failed in `test/b2.ts` with an `AbortError` from a 15 second `once` timeout, which the concurrent runner does not change.
Earlier runs during development, recorded as start and end samples only, took 595s (before, 87.0 / 73.6), 231s, 162s, 164s, 158s and 149s (after, loads between 6 and 80), and one after run at start load 72 took 400s.

## Test names and counts

- `test/b2.ts`: 451 cases pass unsharded on 63746bb.
- On this branch the four shards report 113, 113, 113 and 112 passing cases, 451 in total.
- The sets of case names are identical except for one case whose name embeds a random temporary directory.
- `scripts/verify.py`: 21 Python tests before and after.
- `test/transport.ts`: 192 route cases before and after.
- Every other test file prints the same pass line before and after.

## Failing then passing proof (fresh worktree of d2b0145)

1. (Repeated on f36eee9 with a temporary cache directory: one appended byte gave `Cached pinned binary digest mismatch`, exit 1 and no `vendor/`; the restored file gave exit 0 and populated `vendor/`.) After appending one byte to the cached kubectl, `npm ci --prefer-offline` failed with `Cached pinned binary digest mismatch: kubectl-linux-amd64; remove <cache path> and retry`, exited 1 and wrote no `vendor/`.
2. After restoring the cache, whose digest is again `4f6a959dcc5b702135f8354cc7109b542a2933c46b808b248a214c1f69f817ea`, `npm ci --prefer-offline` exited 0 and populated `vendor/`.
3. With one assertion in `test/b2.ts` changed, `KUBERNETES_AXI_TEST_REQUIRE_NETNS=1 npm test --offline` exited 1 with `failed: b2 shard 2/4 (exit 1)`; repeated on f36eee9 with the expected outcome of the last assertion in `test/b2.ts` replaced, it exited 1 with `failed: b2 shard 3/4 (exit 1)`.
4. With both restored, the exact check passed in 162s (table above).
5. Review round fixes in c0eaad4: a verified `vendor/` binary now fills an empty cache, and `test/binary-cache.ts` serves the pinned bytes from a local HTTP server so a miss must reach the download (one request), a forged download is rejected without filling the cache, and a hit or vendored binary makes no request.
   Against the previous `scripts/check-binaries.ts` the new test fails with `a verified vendored binary must populate an empty cache`; against the fixed script it passes, and the exact check passed in 164s with `== binary-cache: exit 0 in 0.5s`.
6. `test/binary-cache.ts` ran inside that passing check as `== binary-cache: exit 0 in 0.4s` and prints `Pinned binary cache passed: miss falls back to download, hit installs offline, tampered cache and vendor files are rejected`.
7. Disabling the cached-digest check in `scripts/check-binaries.ts` makes `test/binary-cache.ts` fail with `a cached file with a different digest must be rejected`, and restoring it makes the test pass.
8. With stubbed `unshare` and `docker` commands whose build fails, `KUBERNETES_AXI_TEST_REQUIRE_NETNS=1 node scripts/netns.ts true` exits 2 and prints the exact `docker build --tag <image> - < scripts/netns.Dockerfile` command.

The runner does not set `npm_config_ignore_scripts`, so `npm pack` in `test/b2.ts`, `test/package-contract.ts` and `scripts/verify.py` runs the `prepare` hook as in the serial chain.
With `prepare` replaced by a command that exits 7, `test/package-contract.ts` passes under `npm_config_ignore_scripts=true` and fails with `Command failed: npm pack` without it.
Three runs of the runner with hooks enabled under `scripts/netns.ts` all exited 0.

Jobs that run `npm pack`, and so the `prepare` build (`b2` shards, `scripts/verify.py`, `test/package-contract.ts`), work in a temporary copy of the checkout with a symlinked `node_modules` and hardlinked `vendor/`, so concurrent builds never rewrite the `dist/` that other jobs read or pack.
With `prepare` replaced by a command that deletes `dist/`, sleeps 6s and rebuilds, the previous runner fails (`transport` and `private-files` exit 1) and the isolated runner passes every job.
### Transport failure at load 28: cause and fix

One earlier run of the isolated runner at load 28 failed `test/transport.ts:126` (a native `kubectl patch` returned `Error from server (InternalError)` with an empty body) and the immediate rerun passed.
Running `test/transport.ts` alone, outside the runner and with only logging added, four copies at a time next to 20 busy loops (load about 25) reproduced it in about half of the runs, so the runner was not the cause.

Cause, found by logging both ends of the host transport bridge in a scratch copy:

1. `src/transport.ts` sent every relay request with Node's `agent: false`, which adds `Connection: close`.
2. The relay answered as soon as it had the whole `PATCH` and closed its end.
3. Node's client then issued its last write for the request, an empty `end()` write (the logged writes were 466 header bytes, 28 body bytes and a zero length write), on the closed socket and got `EPIPE`.
4. That `error` event arrived before the already complete 200 reply was read, so the bridge's error handler answered 502 and kubectl printed `InternalError` for a write the relay had served.

Fix: `src/transport.ts` now sends `connection: keep-alive`, so the relay does not close after one reply, and the default agent still closes the client socket once the reply has been read.
`test/transport.ts` records the `Connection` header of every relay request and asserts it is `keep-alive`; against the previous `src/transport.ts` that assertion fails (`"connection":"close"`), against the fix `test/transport.ts` passes.

Reliability under load, same stress as above (four standalone copies of `test/transport.ts` next to 20 busy loops, load about 25 to 28):

| Code | Standalone copies run | Failed at the native `kubectl patch` |
|---|---|---|
| Before the fix (with logging added) | 16 | 8 |
| After the fix | 24 | 0 |

The exact check at 7fc4209, fresh detached worktrees, 14 to 24 busy loops added so the load is at or above the load-28 range:

| Run | Isolation tier | Wall time | Mean one-minute load |
|---|---|---|---|
| 7fc4209 | `unshare` | 188s | 27.3 |
| 7fc4209 | Docker image | 177s | 20.0 |
| 7fc4209 | `unshare` | 174s | 19.3 |
| 7fc4209 | `unshare` | 531s | 27.0 |
| 7fc4209 | Docker image | 254s | 30.9 |

All five pass, with the test names and counts unchanged.
The 531s run shared the host with heavy jobs from other users and is the slowest observed; it is still under the 15 minute target.

## Network isolation image

The image was built with the repository build path: `docker build --tag kubernetes-axi-netns:7ceaa8ecbff2 - < scripts/netns.Dockerfile`.
That tag is the one `scripts/netns.ts` derives from the Dockerfile hash.
Image ID: `sha256:8d9ab82152620173a83c3fe61c84e8acdc41fbe927d1bb5f946b653fb9501479`.
The image was kept and not pruned: `docker image inspect kubernetes-axi-netns:7ceaa8ecbff2 --format '{{.ID}}'` reports the same ID after every run above.
On the measurement host `unshare --user --map-root-user --net` succeeds, so the checks used that tier and the retained image is the fallback tier.
