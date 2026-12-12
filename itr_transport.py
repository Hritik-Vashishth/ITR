"""Bounded ITR/2 codec. Legacy journal serialization remains reproducible."""
import base64
import hashlib
import json
import re
import tempfile
import zlib

CHUNK = 24000
MAX_BYTES = 128 * 1024 * 1024
MAX_PARTS = (MAX_BYTES + CHUNK - 1) // CHUNK
MAX_RECORD = 65536
POLICIES = ('legacy-preview-v1', 'compact-v1')


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def constant(value):
    raise ValueError('nonfinite JSON constant')


def encode(kind, fields):
    return 'ITR/2 ' + kind + '\n' + json.dumps(fields, sort_keys=True, separators=(',', ':'), allow_nan=False)


def decode(body, kind):
    need(isinstance(body, str) and len(body) <= MAX_RECORD, 'record size outside bounds')
    header, raw = body.split('\n', 1)
    need(header == 'ITR/2 ' + kind, 'unexpected ITR record type')
    try:
        fields = json.loads(raw, object_pairs_hook=unique, parse_constant=constant)
    except RecursionError as exc:
        raise ValueError('record nesting too deep') from exc
    need(isinstance(fields, dict), 'invalid record')
    return fields


def valid_id(value):
    return type(value) is int and 0 < value <= 2**63 - 1


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def identity(repo, issue, digest):
    return sha(json.dumps([repo.lower(), issue, digest]).encode())


def part_body(data, index, previous, transfer, policy):
    need(policy in POLICIES and 0 < len(data) <= CHUNK, 'invalid part or encoding policy')
    fields = dict(index=index, previous=previous, sha256=sha(data), base64=base64.b64encode(data).decode('ascii'))
    if transfer is not None:
        fields['transfer'] = transfer
    compressed = zlib.compress(data, 6)
    alternate = dict(fields, codec='zlib', base64=base64.b64encode(compressed).decode('ascii'))
    if policy == 'legacy-preview-v1':
        if len(compressed) < len(data):
            fields = alternate
        fields['text_preview'] = data.decode('utf-8', errors='replace')
        body = encode('PART', fields)
        if len(body) > 60000:
            del fields['text_preview']
            body = encode('PART', fields)
        return body
    # Select actual serialized size, not merely compressed byte length.
    raw, packed = encode('PART', fields), encode('PART', alternate)
    return packed if len(packed.encode('utf-8')) < len(raw.encode('utf-8')) else raw


def send(repo, issue, stream, emit, transfer=None, policy='compact-v1', *, screen=None):
    need(policy in POLICIES, 'unknown encoding policy')
    # Preflight complete immutable bytes before the first emit; disk-backed and capped.
    with tempfile.TemporaryFile() as snapshot:
        full = hashlib.sha256()
        total = 0
        while data := stream.read(CHUNK):
            need(isinstance(data, bytes) and len(data) <= CHUNK, 'invalid stream chunk')
            total += len(data)
            need(total <= MAX_BYTES, 'transfer exceeds byte limit')
            snapshot.write(data)
            full.update(data)
        need(total > 0, 'empty report; capture output before sending')
        digest = full.hexdigest()
        need(transfer is None or transfer == identity(repo, issue, digest), 'transfer identity mismatch')
        snapshot.seek(0)
        if screen is not None:
            hits = screen(snapshot)
            need(not hits, 'sensitive-data rules matched: ' + ', '.join(hits))
            snapshot.seek(0)
        previous = None
        count = 0
        while data := snapshot.read(CHUNK):
            count += 1
            previous = emit(part_body(data, count, previous, transfer, policy), count - 1)
            need(valid_id(previous), 'invalid emitted comment ID')
        receipt = dict(parts=count, bytes=total, sha256=digest, last=previous)
        if transfer is not None:
            receipt['transfer'] = transfer
        cid = emit(encode('RECEIPT', receipt), count)
        need(valid_id(cid), 'invalid emitted receipt ID')
        return cid, digest


def retrieve(repo, issue, cid, output, read, unpack_v1, *, receipt_check=None, staging=None):
    need(valid_id(cid), 'invalid receipt ID')
    body = read(repo, issue, cid)
    need(isinstance(body, str) and len(body) <= MAX_RECORD, 'record size outside bounds')
    if body.startswith('ITR/1\n'):
        need(receipt_check is None, 'authenticated retrieval requires an ITR/2 receipt')
        output.write(unpack_v1(body))
        return
    receipt = decode(body, 'RECEIPT')
    count, total, previous = receipt['parts'], receipt['bytes'], receipt['last']
    need(type(count) is int and 1 <= count <= MAX_PARTS and type(total) is int and 1 <= total <= MAX_BYTES, 'receipt resource limit')
    need((count - 1) * CHUNK < total <= count * CHUNK and valid_id(previous), 'invalid receipt length or last ID')
    need(valid_hash(receipt['sha256']), 'invalid receipt digest')
    transfer = receipt.get('transfer')
    need(transfer is None or transfer == identity(repo, issue, receipt['sha256']), 'receipt transfer identity mismatch')
    if receipt_check is not None:
        receipt_check(receipt)
    visited = {cid}
    with tempfile.TemporaryFile(dir=staging) as tmp:
        for index in range(count, 0, -1):
            need(valid_id(previous) and previous not in visited, 'invalid or repeated chain ID')
            visited.add(previous)
            part = decode(read(repo, issue, previous), 'PART')
            need(part.get('transfer') == transfer, 'part transfer identity mismatch')
            need(type(part['index']) is int and part['index'] == index, 'part order mismatch')
            need(valid_hash(part['sha256']), 'invalid part digest')
            encoded = part['base64']
            need(isinstance(encoded, str) and len(encoded) <= 4 * ((CHUNK + 2) // 3), 'encoded part size outside bounds')
            data = base64.b64decode(encoded, validate=True)
            expected = total - (count - 1) * CHUNK if index == count else CHUNK
            codec = part.get('codec', 'raw')
            if codec == 'zlib':
                decoder = zlib.decompressobj()
                try:
                    data = decoder.decompress(data, expected + 1)
                except zlib.error as exc:
                    raise ValueError('invalid compressed part') from exc
                need(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail, 'invalid compressed part')
            else:
                need(codec == 'raw', 'unsupported codec')
            need(len(data) == expected and sha(data) == part['sha256'], 'part integrity mismatch')
            previous = part['previous']
            need(previous is None if index == 1 else valid_id(previous), 'invalid chain predecessor')
            tmp.seek((index - 1) * CHUNK)
            tmp.write(data)
        tmp.seek(0)
        full = hashlib.sha256()
        while data := tmp.read(CHUNK):
            full.update(data)
        need(full.hexdigest() == receipt['sha256'], 'report integrity mismatch')
        tmp.seek(0)
        while data := tmp.read(CHUNK):
            output.write(data)
