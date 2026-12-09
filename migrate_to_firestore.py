import argparse
import base64
import json
import os
import re

import firebase_admin
import pymysql
from firebase_admin import credentials, firestore
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

from dotenv import load_dotenv
load_dotenv('.env')


TABLES = ('users', 'tokens', 'avatars', 'mfa')
BATCH_SIZE = 400
USERNAME_PATTERN = re.compile(r'^[A-Za-z0-9_.-]+$')


def from_env(name):
    enc = os.getenv(name)
    if enc:
        dec = base64.b64decode(enc).decode()
        conf = json.loads(dec)
        return credentials.Certificate(conf)


def validate_document_id(document_id):
    if (
        not document_id
        or '/' in document_id
        or document_id in {'.', '..'}
        or (document_id.startswith('__') and document_id.endswith('__'))
        or len(document_id.encode('utf-8')) > 1500
    ):
        raise ValueError(f'Invalid Firestore document ID: {document_id!r}')
    return document_id


def build_documents(users, tokens, avatars, mfa):
    documents = {table: {} for table in TABLES}
    username_by_user_id = {}

    def add(collection, document_id, data):
        document_id = validate_document_id(document_id)
        if document_id in documents[collection]:
            raise ValueError(
                f'Duplicate legacy {collection} document ID: {document_id!r}'
            )
        documents[collection][document_id] = data

    for row in users:
        username = row.get('USERNAME')
        legacy_id = row.get('ID')
        if not isinstance(username, str) or not USERNAME_PATTERN.fullmatch(username):
            raise ValueError(f'Invalid legacy username: {username!r}')
        if legacy_id is None or str(legacy_id) in username_by_user_id:
            raise ValueError(f'Duplicate or missing legacy user ID: {legacy_id!r}')
        username_by_user_id[str(legacy_id)] = username

        data = dict(row)
        data['ID'] = username
        data['USERNAME'] = username
        add('users', f'user_{username}', data)

    for row in tokens:
        data = dict(row)
        legacy_user_id = row.get('USERID')
        username = username_by_user_id.get(str(legacy_user_id))
        if username is None:
            raise ValueError(
                f'Token {row.get("TOKEN")!r} refers to missing user '
                f'ID {legacy_user_id!r}'
            )
        token = row.get('TOKEN')
        if not isinstance(token, str):
            raise ValueError(f'Invalid legacy token: {token!r}')
        data['USERID'] = username
        add('tokens', token, data)

    for row in avatars:
        username = row.get('USERNAME')
        if not isinstance(username, str) or not USERNAME_PATTERN.fullmatch(username):
            raise ValueError(f'Invalid avatar username: {username!r}')
        add('avatars', username, {
            'USERNAME': username,
            'URL': row['URL'],
        })

    for row in mfa:
        legacy_user_id = row.get('USERID')
        username = username_by_user_id.get(str(legacy_user_id))
        if username is None:
            raise ValueError(
                f'MFA record refers to missing user ID {legacy_user_id!r}'
            )
        data = dict(row)
        data['USERID'] = username
        add('mfa', username, data)

    return documents


def read_legacy_tables(connection):
    return {
        table: [
            dict(row._mapping)
            for row in connection.execute(text(f'SELECT * FROM `{table}`'))
        ]
        for table in TABLES
    }


def initialize_firestore():
    credential = from_env('CREDS')
    app = firebase_admin.initialize_app(credential)
    return firestore.client(app=app)


def migrate(database_uri, dry_run=False, overwrite=False):
    pymysql.install_as_MySQLdb()
    engine = create_engine(database_uri, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            legacy = read_legacy_tables(connection)
    finally:
        engine.dispose()

    documents = build_documents(
        legacy['users'],
        legacy['tokens'],
        legacy['avatars'],
        legacy['mfa'],
    )
    print('Legacy records: ' + ', '.join(
        f'{collection}={len(records)}'
        for collection, records in documents.items()
    ))

    db = initialize_firestore()
    pending = []
    collisions = []
    for collection, records in documents.items():
        for document_id, data in records.items():
            reference = db.collection(collection).document(document_id)
            if reference.get().exists:
                collisions.append((collection, document_id))
            pending.append((collection, document_id, data, reference))
    if collisions and not overwrite:
        examples = ', '.join(
            f'{collection}/{document_id}' for collection, document_id in collisions[:10]
        )
        message = (
            f'{len(collisions)} Firestore document(s) already exist '
            f'({examples}). Rerun with --overwrite to replace them.'
        )
        if dry_run:
            print(f'Dry run: {message}')
            return
        raise RuntimeError(message)

    if dry_run:
        print('Dry run complete; no Firestore documents were written.')
        if collisions:
            print(f'Existing documents that would be replaced: {len(collisions)}')
        return

    batch = db.batch()
    batch_count = 0
    for _, _, data, reference in pending:
        batch.set(reference, data)
        batch_count += 1
        if batch_count == BATCH_SIZE:
            batch.commit()
            batch = db.batch()
            batch_count = 0
    if batch_count:
        batch.commit()

    print('Firestore migration complete.')


def main():
    parser = argparse.ArgumentParser(
        description='Copy legacy SQL auth data into Google Cloud Firestore.'
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='validate and report records without writing Firestore documents',
    )
    parser.add_argument(
        '--overwrite',
        action='store_true',
        help='replace Firestore documents that already exist',
    )
    args = parser.parse_args()

    database_uri = os.getenv('DB_URI')
    if not database_uri:
        parser.error('DB_URI must contain the legacy SQLAlchemy database URL')

    try:
        migrate(database_uri, dry_run=args.dry_run, overwrite=args.overwrite)
    except (RuntimeError, ValueError, SQLAlchemyError) as error:
        parser.exit(1, f'Migration failed: {error}\n')


if __name__ == '__main__':
    main()
