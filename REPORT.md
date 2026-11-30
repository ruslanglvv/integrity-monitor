# Local File Integrity Monitor

**Network and Cyber Security · Group Project · Security Engineering**

## I. Goal and team responsibilities

Build a local tool that compares the current contents of a directory with a trusted baseline. The proof of concept succeeds when it reports zero differences for an unchanged folder, correctly identifies added, modified, and missing files, and exits with an error if the baseline is invalid.

The use case is a configuration directory whose files may drift from a known-good state. An operator creates the baseline after reviewing the files, then checks the directory after a maintenance window or when investigating unexpected behavior. Each alert gives the operator a relative path to review.

The following allocation defines each team member's responsibilities.

| Team member | Area of responsibility |
| --- | --- |
| Babak Huseynov (@poincare) | Directory traversal, SHA-256 hashing, and baseline storage. |
| Ruslan Golovanov (@ruslangolovanov) | Change classification, command-line interface, and exit codes. |
| Leonid Kalutskih (@leonles) | Acceptance tests, regression checks, and verification of results. |
| Aitemir Melisov (@Melisov) | Reproducible demo, report integration, and release documentation. |

## II. Execution plan and methodology

The infrastructure is a single Windows workstation with Node.js 22, a directory of sample files, and a JSON baseline stored outside that directory.

The baseline records the schema version, hashing algorithm, and one digest per relative path. The baseline directory is the trust boundary. The workflow assumes that the operator verifies the initial files and that access controls protect the baseline from unauthorized writes. A digest identifies a change in file contents, while the operator determines whether the change was authorized.

```text
Trusted directory -- init --> SHA-256 hashes --> baseline.json
Current directory -- check -> SHA-256 hashes --> compare with baseline
                                                       |
                                                       v
                                             Change list and exit code
```

1. Establish a baseline while the directory is in a known-good state.
2. Recursively list regular files and stream their contents into a SHA-256 hash. Use paths relative to the monitored directory so nested files can be compared.
3. Check the directory again and compare the two sets of relative paths and hashes. New paths are added, absent paths are missing, and a different digest at an existing path indicates changed content.
4. Verify the checks with temporary sample files and an automated test suite.

## III. Proof of concept and tests

The [monitor](monitor.mjs) handles hashing, comparison, and baseline storage. The [CLI](cli.mjs) handles arguments, formatted output, and exit codes. The [demo](demo.mjs) creates temporary sample data and removes it after running. The [tests](monitor.test.mjs) exercise the CLI through its normal entry point.

| Scenario | Observed result |
| --- | --- |
| Baseline created | Two files recorded. Exit code 0. |
| Unchanged folder | Zero changes. Exit code 0. |
| Added, modified, and deleted files | `ADDED "notes.txt"`, `MODIFIED "settings.txt"`, and `MISSING "inventory.txt"`. Exit code 1. |
| Existing or in-folder baseline on initialization | Rejected. The existing baseline was preserved. Exit code 2. |
| Missing baseline or malformed hash data | Rejected. Exit code 2. |
| Known SHA-256 test vector | The digest recorded for the empty file matches the expected 64-character value. |
| Same-size edit to a nested file | Reported as modified by its relative path. The original and replacement strings are both eight bytes. |

All three automated tests passed on Windows with Node.js v22.16.0. The demo prints the baseline configuration and reproduces the clean scan, the three change types, and rejection of the malformed digest. From the project folder, run `node --test monitor.test.mjs` and `node demo.mjs`.

## IV. Difficulties and skills

A baseline in the monitored directory would appear as an addition on the next scan. The CLI resolves paths and requires the baseline outside that directory. Exclusive creation preserves a baseline when initialization is run again. Tests cover both cases. The work exercised streaming hashes, recursive traversal, structured validation, and testing CLI exit codes.

A live scan can produce inconsistent results if files change during traversal. Run the proof of concept on a quiet directory. It compares path names and content and skips symbolic links. Protect the baseline with filesystem permissions. An actor who can alter the baseline can invalidate the comparison.

## V. Conclusion

The proof of concept detected all three simulated file changes and returned zero differences for the unchanged folder. It is suitable for periodic checks of a small, stable folder with a protected baseline. An operator still needs to review each flagged change to determine whether it was expected.

## Demo and submission

1. Open the [README](README.md) and briefly describe the sample folder and separate baseline.
2. Run `node demo.mjs`. Point out the baseline version, algorithm and relative paths. Show the clean scan, the three change messages and the invalid-digest error, with their exit codes.
3. Run `node --test monitor.test.mjs` and show the pass count.

**Public source repository** [GitHub — integrity-monitor](https://github.com/ruslanglvv/integrity-monitor)

**Demo video** [Watch the 45-second demonstration on GitHub](https://github.com/ruslanglvv/integrity-monitor/blob/main/Integrity%20Monitor%20Demo.mp4)
