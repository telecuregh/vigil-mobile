"""Offline message regression check. Only aggregate counts go to stdout."""
import csv
import hashlib
import json
import re
import subprocess
import sys
import zipfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

root = Path(__file__).resolve().parents[2]
data = root / 'ml/data/external-check'
checks = {
    'uci.zip': '1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3',
    'reports.csv': '1bbd1e9e82c3ea023112207b80da268a5c4a07d2353c2b0898360ab037fa9a64',
    'Phishing_validation_emails_v4.csv': '40a60ab8f33a9b7a5b7da55af8607b172742761b4ca93d860f3dddf9441dfa42',
    'phishing_v4_metadata.csv': '239e38af25cc7327d644a284ce920cabde5fb86bd45bca1b2d826535b3207436'
}


def checked(name):
    file = data / name
    if hashlib.sha256(file.read_bytes()).hexdigest() != checks[name]:
        raise ValueError('Dataset version changed: ' + name)
    return file


def read(name):
    with checked(name).open(encoding='utf-8-sig', newline='') as f:
        yield from csv.DictReader(f)


def clean(text):
    return ' '.join(text.split())


def ordinary_sms():
    with zipfile.ZipFile(checked('uci.zip')) as archive:
        lines = archive.read('SMSSpamCollection').decode('utf8').splitlines()
    texts = {clean(line[4:]) for line in lines if line.startswith('ham\t')}
    for text in sorted(texts, key=lambda s: hashlib.sha256(s.encode()).digest())[:500]:
        yield ('sms-ordinary', 'uci', 'sms', 0, text)


def pairs_for(group):
    with Path(__file__).with_name(group + '.tsv').open(encoding='utf8') as pairs:
        for topic, ordinary, request in csv.reader(pairs, delimiter='\t'):
            for mode in ('sms', 'email'):
                yield (group + '-' + mode, topic, mode, 0, ordinary)
                yield (group + '-' + mode, topic, mode, 1, request)


def sample():
    yield from pairs_for('transfer')
    yield from pairs_for('reported')
    yield from ordinary_sms()
    groups = defaultdict(dict)
    for row in read('reports.csv'):
        key = row['scam_type']
        if row['language'] != 'English' or key not in ['banking', 'government', 'delivery', 'telecom', 'hey mum/dad']:
            continue
        text = clean(row['text'])
        if not 12 <= len(text) <= 1200:
            continue
        template = re.sub(r'https?://\S+|www\.\S+|\b[\w.-]+\.[a-z]{2,}(?:/\S*)?|\d+', '#', text.lower())
        groups[key].setdefault(hashlib.sha256(template.encode()).hexdigest(), text)
    for key, entries in sorted(groups.items()):
        for idx, digest in enumerate(sorted(entries)[:400]):
            yield ('sms-dev' if idx % 4 == 0 else 'sms-test', key, 'sms', 1, entries[digest])
    yield from validation_emails()


def validation_emails():
    for idx, (row, meta) in enumerate(zip(read('Phishing_validation_emails_v4.csv'),
                                         read('phishing_v4_metadata.csv'), strict=True), 1):
        assert row["record_id"] == f"R{idx:04d}" == meta['record_id'] and row['email_type'] == meta['email_type']
        assert row['email_type'] in ('Phishing Email', 'Safe Email')
        yield ('email-v4', meta['intent_id'], 'email',
               int(row['email_type'] == 'Phishing Email'), clean(row['email_text']))


def score(batch):
    text = ''.join(f'{i}\t{row[2]}\t{row[4]}\n' for i, row in batch)
    process = subprocess.run(['java', '-XX:-UsePerfData', '-Xmx512m', '-cp', sys.argv[1], 'OfflineScore'],
                             input=text, capture_output=True, encoding='utf8', cwd=root/'app', check=True)
    output = {}
    for line in process.stdout.splitlines():
        i, flag, severity = line.split('\t')
        output[int(i)] = (int(flag), severity)
    return output


def broad():
    """Use only the checked archives and existing local examples. Never visit a message URL."""
    from archive_mail import comparison, sample as archive_sample
    yield from sample()
    yield from archive_sample()
    for _, group, mode, label, body in comparison(4001, 12000):
        yield ('long-archive', group, mode, label, body)
    data_dir = root / 'app/src/test/resources'
    def table(name):
        with (data_dir / name).open(encoding='utf8') as f:
            for line in f:
                yield line.rstrip('\n').split('\t')
    for category, title, body in table('mail_examples.tsv'):
        yield ('category-email', category, 'email', int(category == 'Needs review'), clean(title + '. ' + body))
    for channel, category, label, body in table('expanded_pairs.tsv'):
        assert label in ('routine', 'review')
        yield ('pairs-' + channel.lower(), category, channel.lower(), int(label == 'review'), clean(body))
    for label, region, body in table('world_messages.tsv'):
        yield ('world-text', region, 'sms', int(label), clean(body))
    for category, ordinary, request in table('intent_pairs.tsv'):
        for label, body in enumerate((ordinary, request)):
            for mode in ('email', 'sms'):
                yield ('intent-' + mode, category, mode, label, clean(body))


if __name__ == '__main__':
    if '--broad' in sys.argv[2:]:
        rows = list(broad())
    elif '--comparison' in sys.argv[2:]:
        from archive_mail import comparison
        rows = list(comparison())
    elif '--with-archive' in sys.argv[2:]:
        from archive_mail import sample as archive_sample
        rows = list(sample()) + list(archive_sample())
    elif '--archive' in sys.argv[2:]:
        from archive_mail import sample as archive_sample
        rows = list(archive_sample())
    else:
        rows = list(validation_emails() if '--email-only' in sys.argv[2:] else sample())
    jobs = list(enumerate(rows))
    answers = {}
    with ThreadPoolExecutor(max_workers=3) as workers:
        for part in workers.map(score, [jobs[i::3] for i in range(3)]):
            answers.update(part)
    assert len(answers) == len(rows)
    summary = defaultdict(Counter)
    archive_id = 0
    email_id = 0
    for i, (group, category, _, label, _) in enumerate(rows):
        flag, severity = answers[i]
        groups = {group, group + '/' + category}
        if group == 'archive':
            archive_id += 1
            groups.add('archive/odd' if archive_id % 2 else 'archive/even')
        if group == 'email-v4':
            email_id += 1  # record_id is verified against its one-based position above
            groups.add('email-v4/odd' if email_id % 2 else 'email-v4/even')
        for key in groups:
            if group in ('sms-dev', 'sms-test'):
                summary[key]['reports'] += 1
                summary[key]['flagged'] += flag
                continue
            summary[key]['scams' if label else 'ordinary'] += 1
            summary[key]['detected' if label else 'false_positives'] += flag
            if not label and severity in ('HIGH', 'CRITICAL'):
                summary[key]['false_high'] += 1
    print(json.dumps(summary, sort_keys=True, indent=2))
