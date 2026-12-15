"""A local review queue for hash-only reports. It cannot change a dataset."""

import re
import sqlite3

from aegivorn_intelligence.contracts import decode, read

KINDS = ('possible-malware', 'false-positive')
STATES = ('pending', 'needs-evidence', 'dismissed', 'reviewed')


def connect(path):
    database = sqlite3.connect(path)
    database.row_factory = sqlite3.Row
    database.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY,
            kind TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            UNIQUE(kind, sha256)
        )
    """)
    return database


def receive(path, source, confirmed):
    report = decode(read(source, 4096))
    if (not isinstance(report, dict) or set(report) != {'schema', 'kind', 'sha256'} or type(report['schema']) is not int
            or report['schema'] != 1 or report['kind'] not in KINDS or not isinstance(report['sha256'], str)
            or not re.fullmatch(r'[a-f0-9]{64}', report['sha256'])):
        raise ValueError('Only a typed hash report is accepted')
    if not confirmed:
        return {'preview': report}
    with connect(path) as database:
        database.execute('BEGIN IMMEDIATE')
        existing = database.execute('SELECT * FROM reports WHERE kind=? AND sha256=?', (report['kind'], report['sha256'])).fetchone()
        if existing:
            return dict(existing, duplicate=True)
        if database.execute('SELECT COUNT(*) FROM reports').fetchone()[0] >= 2000:
            raise ValueError('Local research inbox reached its 2000-report limit')
        result = database.execute('INSERT INTO reports(kind, sha256) VALUES (?, ?)', (report['kind'], report['sha256']))
        return dict(database.execute('SELECT * FROM reports WHERE id=?', (result.lastrowid,)).fetchone(), duplicate=False)


def triage(path, record_id, status):
    if (record_id is None) != (status is None) or (status is not None and status not in STATES):
        raise ValueError('Choose both a report ID and a valid status to update a record')
    with connect(path) as database:
        if record_id is None:
            return {'reports': [dict(row) for row in database.execute('SELECT * FROM reports ORDER BY id DESC LIMIT 100')]}
        database.execute('UPDATE reports SET status=? WHERE id=?', (status, record_id))
        row = database.execute('SELECT * FROM reports WHERE id=?', (record_id,)).fetchone()
        if not row:
            raise ValueError('Report ID not found')
        return dict(row)
