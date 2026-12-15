"""Inventory pinned local archives without extraction or execution."""

import hashlib
from pathlib import PurePosixPath
import tarfile
import zipfile

ARCHIVE_LIMIT = 128 * 1024 * 1024
TOTAL_LIMIT = 512 * 1024 * 1024
FILE_LIMIT = 16 * 1024 * 1024
MEMBER_LIMIT = 30_000


def checksum(stream, limit):
    value = hashlib.sha256()
    size = 0
    for block in iter(lambda: stream.read(65536), b''):
        size += len(block)
        if size > limit:
            raise ValueError('Corpus file exceeds its byte budget')
        value.update(block)
    return value.hexdigest(), size


def member_name(name):
    p = PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts or '\\' in name or ':' in name or any(ord(char) < 32 for char in name):
        raise ValueError('Unsafe archive member path')
    return p.as_posix()


def inventory(path, expected, source, version):
    files = {}
    seen = set()
    total = 0
    with path.open('rb') as raw:
        actual, _ = checksum(raw, ARCHIVE_LIMIT)
        if actual != expected:
            raise ValueError('Archive SHA-256 does not match the operator pin')
        raw.seek(0)
        if zipfile.is_zipfile(raw):
            archive = zipfile.ZipFile(raw)
            entries = ((member.filename, member.file_size, member.is_dir(),
                        (member.external_attr >> 16) & 0o170000 not in (0, 0o100000, 0o040000), member)
                       for member in archive.infolist())
            open_member = archive.open
        else:
            raw.seek(0)
            archive = tarfile.open(fileobj=raw, mode='r|*')
            entries = ((member.name, member.size, member.isdir(), not (member.isdir() or member.isfile()), member)
                       for member in archive)
            open_member = archive.extractfile
        with archive:
            for index, (name, declared, directory, special, member) in enumerate(entries):
                name = member_name(name)
                if index >= MEMBER_LIMIT or name in seen or special:
                    raise ValueError('Archive member is duplicate, special, or over the count limit')
                seen.add(name)
                if directory:
                    continue
                if declared > FILE_LIMIT or total + declared > TOTAL_LIMIT:
                    raise ValueError('Corpus exceeds its unpacked budget')
                with open_member(member) as stream:
                    sha, size = checksum(stream, FILE_LIMIT)
                if size != declared:
                    raise ValueError('Archive member length mismatch')
                total += size
                files[name] = sha
    return {'source': source, 'version': version, 'archive_sha256': actual, 'files': files, 'total_bytes': total}
