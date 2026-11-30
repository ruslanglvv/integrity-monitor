# Local File Integrity Monitor

A Security Engineering proof of concept for the Network and Cyber Security group assignment. It records SHA-256 fingerprints of regular files and reports additions, content changes, and missing files. It runs locally with Node.js 22 and uses only built-in modules.

## Run the demo

[Watch the 45-second demo](Integrity%20Monitor%20Demo.mp4) or reproduce it locally.

From this folder:

```sh
node demo.mjs
node --test monitor.test.mjs
```

The demo creates a fresh temporary folder and prints the baseline JSON. It checks an unchanged folder, reports one added, one modified and one missing file, and then demonstrates how the CLI rejects an invalid baseline. It prints the exit code for each stage and removes the temporary sample files on exit.

## Monitor your own folder

From this folder, replace the example paths with an existing folder and a new baseline filename. The baseline's parent folder must already exist.

```sh
node cli.mjs init "./sample-folder" "./baseline.json"
node cli.mjs check "./sample-folder" "./baseline.json"
```

| Exit code | Meaning |
| --- | --- |
| 0 | Baseline saved or no differences found |
| 1 | One or more differences found |
| 2 | The baseline or scan could not be processed |

Create the baseline from a trusted, quiet folder and store it in a location with restricted write access. The monitor ignores symbolic links and special files. It checks file contents and paths on demand. Permissions, timestamps, continuous monitoring and atomic filesystem snapshots are outside its scope. A changed or replaced baseline can invalidate the comparison.

See [Project Report](REPORT.md) for the method, results, team role template, and submission checklist.
