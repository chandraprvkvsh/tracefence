# Privacy and security boundaries

- This project has no telemetry, model calls, web requests or automatic upload.
  It opens only the explicit input/policy files and optional output requested by
  the caller. Tool arguments naming other files, commands or URLs stay inert data.
- Raw trace arguments, outputs, input paths, session IDs and unknown tool names
  are omitted from reports. This avoids an incomplete redaction pass. Static
  finding descriptions, canonical tool names, counts and source line numbers
  remain; reports are not anonymous and can still be sensitive.
- The tool does not sanitize or alter the source trace. Keep originals private.
  It does not scan Git history or make arbitrary files safe to publish. No broad
  personal-information detector or redaction guarantee is provided.
- Files in this repository are synthetic. Do not add real incidents, customer
  data, health records, credentials, local endpoints or personal machine paths.
- JSON input is bounded in bytes, depth, nodes and strings. Duplicate keys and
  non-finite values are rejected. Unknown record shapes fail, rather than being
  silently ignored. Findings and session-state growth are capped.
- Supported systems are Linux/macOS. File opens reject symlink paths and special
  input files; new output uses exclusive creation and mode 0600. A local adversary
  who can race directory replacement or modify the Python runtime is outside this
  boundary. Interrupted/disk-full writes can leave an incomplete new report; an
  I/O failure returns 2. This is not a transactional storage system.
- No alerts means no implemented rule matched, not that activity is safe. Shell
  obfuscation, scripting languages, unsupported tools and secret formats can evade
  matching. Credential heuristics can flag harmless examples. A declared-completed
  read is not proof the file was actually accessed. No prompt-injection prevention,
  exfiltration proof, permission enforcement or OS sandbox is claimed.
