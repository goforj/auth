"""Exercise the private package:publish CLI without changing either repository."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile


def snapshot(root):
    entries = {}
    for path in root.rglob('*'):
        stat = path.stat()
        digest = None if path.is_dir() else hashlib.sha256(path.read_bytes()).hexdigest()
        entries[str(path.relative_to(root))] = (path.is_dir(), stat.st_mode, stat.st_mtime_ns, digest)
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--forj', required=True, type=Path)
    parser.add_argument('--auth', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    binary = args.forj.resolve()
    auth = args.auth.resolve()
    root = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix='package-publish-proof-', dir='/tmp'))
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        parser.error('--output must be empty')
    env = dict(os.environ, GOWORK='off')
    transcript = root / 'commands.log'
    print('Evidence:', root, flush=True)

    def run(argv, cwd, success=True):
        argv = [str(a) for a in argv]
        command = shlex.join(argv)
        print(command, flush=True)
        result = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=180)
        with transcript.open('a') as log:
            log.write(f'cwd={cwd}\n$ {command}\nexit={result.returncode}\n{result.stdout}{result.stderr}\n')
        if (result.returncode == 0) != success:
            raise AssertionError(f'Unexpected status {result.returncode}: {command}\n{result.stdout}{result.stderr}')
        return result.stdout + result.stderr

    def project(name, module, replacement):
        directory = root / name
        directory.mkdir()
        (directory / 'go.mod').write_text(f'module example.test/{name}\n\ngo 1.25.0\n\nrequire {module} v0.0.0\n\nreplace {module} => {replacement}\n')
        (directory / '.goforj.yml').write_text(f'project_name: {name}\nmodule_name: example.test/{name}\n')
        (directory / 'CUSTOM.txt').write_text('Project-owned customization\n')
        selected = json.loads(run(['go', 'list', '-m', '-json', module], directory))
        assert Path(selected['Replace']['Dir']).resolve() == replacement.resolve(), selected
        return directory

    def publish(directory, module, group, mode, success=True):
        return run([binary, 'package:publish', module, '--group', group, mode], directory, success)

    def proof(directory, module, group, source):
        assets = {str(p.relative_to(source)): p.read_bytes() for p in source.rglob('*') if p.is_file()}
        assert any(p.endswith('.go') for p in assets), assets
        original = snapshot(directory)
        preview = publish(directory, module, group, '--diff')
        assert snapshot(directory) == original, 'Preview changed the Project'
        for path in assets:
            assert path in preview, f'Preview omitted {path}'
        publish(directory, module, group, '--apply')
        after = snapshot(directory)
        expected_paths = set(original) | set(assets)
        for path in assets:
            expected_paths.update(str(parent) for parent in Path(path).parents if str(parent) != '.')
        assert set(after) == expected_paths, 'Apply created unrelated paths'
        for path, data in assets.items():
            assert (directory / path).read_bytes() == data, path
        expected_files = {p for p in after if not after[p][0]}
        assert expected_files == {p for p in original if not original[p][0]} | set(assets), 'Apply wrote unrelated files'
        for path in original:
            assert after[path] == original[path], f'Apply changed owner file {path}'
        publish(directory, module, group, '--apply')
        assert snapshot(directory) == after, 'Repeated apply changed the Project'
        run(['go', 'test', '-mod=mod', './...'], directory)
        paths = sorted(assets)
        missing = directory / paths[0]
        conflict = directory / paths[-1]
        conflict.write_bytes(conflict.read_bytes() + b'\n// Project-owned customization.\n')
        if missing != conflict:
            missing.unlink()
        before = snapshot(directory)
        preview = publish(directory, module, group, '--diff')
        assert 'Project-owned customization' in preview, 'Conflict diff omitted existing content'
        assert snapshot(directory) == before, 'Conflict preview changed files'
        refused = publish(directory, module, group, '--apply', success=False)
        assert paths[-1] in refused, 'Conflict refusal omitted its destination'
        assert snapshot(directory) == before, 'Conflict apply partially wrote the group'
        if missing != conflict:
            missing.write_bytes(assets[paths[0]])
        return assets

    auth_project = project('auth-project', 'github.com/goforj/auth', auth)
    auth_assets = proof(auth_project, 'github.com/goforj/auth', 'models', auth / 'goforj/publish/models')
    assert set(auth_assets) == {'internal/users/user.go'}, auth_assets.keys()
    newer = root / 'auth-newer'
    newer.mkdir()
    shutil.copy2(auth / 'go.mod', newer / 'go.mod')
    if (auth / 'go.sum').exists():
        shutil.copy2(auth / 'go.sum', newer / 'go.sum')
    shutil.copytree(auth / 'goforj', newer / 'goforj')
    changed = newer / 'goforj/publish/models' / sorted(auth_assets)[-1]
    changed.write_bytes(changed.read_bytes() + b'\n// New package version marker.\n')
    run(['go', 'mod', 'edit', '-require=github.com/goforj/auth@v0.0.1', '-replace=github.com/goforj/auth=' + str(newer)], auth_project)
    selected = json.loads(run(['go', 'list', '-m', '-json', 'github.com/goforj/auth'], auth_project))
    assert selected['Version'] == 'v0.0.1' and Path(selected['Replace']['Dir']).resolve() == newer.resolve()
    before = snapshot(auth_project)
    preview = publish(auth_project, 'github.com/goforj/auth', 'models', '--diff')
    assert 'New package version marker' in preview and 'Project-owned customization' in preview, preview
    assert snapshot(auth_project) == before, 'New version preview rewrote customizations'
    publish(auth_project, 'github.com/goforj/auth', 'models', '--apply', success=False)
    assert snapshot(auth_project) == before, 'New version apply rewrote customizations'

    parcel = root / 'parcel-module'
    parcel.mkdir()
    (parcel / 'go.mod').write_text('module example.test/parcel\n\ngo 1.25.0\n')
    group = parcel / 'goforj/publish/parcel/internal/parcel'
    group.mkdir(parents=True)
    (group / 'parcel.go').write_text('package parcels\n\n// Label identifies this independently published package.\nconst Label = "parcel"\n')
    (group / 'parcel_test.go').write_text('package parcels\n\nimport "testing"\n\n// TestLabel compiles and verifies the independently published declaration.\nfunc TestLabel(t *testing.T) { if Label != "parcel" { t.Fatal(Label) } }\n')
    parcel_project = project('parcel-project', 'example.test/parcel', parcel)
    proof(parcel_project, 'example.test/parcel', 'parcel', parcel / 'goforj/publish/parcel')
    print('PASS: read-only previews, exact Go sources, compilation, idempotency, whole-group conflict preflight, preserved owner files, newer selected replacement preview, unrelated module and package declaration.', flush=True)


if __name__ == '__main__':
    main()
