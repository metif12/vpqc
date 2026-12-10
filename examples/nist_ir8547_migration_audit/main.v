module main

import os
import vpqc.migration

fn main() {
	tmp := os.join_path(os.temp_dir(), 'vpqc_example_audit')
	os.rmdir_all(tmp) or {}
	os.mkdir_all(tmp) or { panic(err) }
	defer {
		os.rmdir_all(tmp) or {}
	}

	os.write_file(os.join_path(tmp, 'v.mod'), "Module {\n\tname: 'legacy_svc'\n\tdependencies: []\n}\n") or {
		panic(err)
	}
	os.write_file(os.join_path(tmp, 'service.v'), 'import crypto.ecdsa\nimport x.crypto.curve25519\nimport vpqc.hybrid\n') or {
		panic(err)
	}

	report := migration.scan_directory(tmp, 100) or { panic(err) }
	println('NIST IR 8547 Audit OK: files=${report.summary.files_scanned} findings=${report.summary.total} migration_required=${report.summary.migration_required}')
	println(report.to_markdown())
}
