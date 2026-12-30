"""Offline false-alarm check on the Apache SpamAssassin public non-spam archives.
Never extract files, visit URLs, or print contents. Score visible subject and text only.
"""
import email
import hashlib
import re
import tarfile
from email import policy
from html.parser import HTMLParser

from pathlib import Path

ARCHIVES = {
    'hard_ham': 'ce2ce67880643dbde65ea7f85bffbfe4417349c4bd80b6b0de56262ae6b0a9c9',
    'easy_ham_2': 'b4bd3dc5ae5b40f38e99a0e41ad7d16b428b56e818e3a6ffa07330d62004dd38'
}


class Visible(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.skip = False

    def handle_starttag(self, tag, attrs):
        if tag in ('style', 'script'):
            self.skip = True

    def handle_endtag(self, tag):
        if tag in ('style', 'script'):
            self.skip = False

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def body(raw):
    message = email.message_from_bytes(raw, policy=policy.default)
    part = message.get_body(preferencelist=('plain', 'html'))
    if part is None:
        return ''
    content = part.get_payload(decode=True)
    if not content:
        return ''
    try:
        text = content.decode(part.get_content_charset() or 'utf8', errors='replace')
    except (LookupError, ValueError):
        text = content.decode('utf8', errors='replace')
    if part.get_content_subtype() == 'html':
        parser = Visible()
        parser.feed(text)
        parser.close()
        text = ' '.join(parser.parts)
    return ' '.join((str(message.get('subject', '')) + '. ' + text).split())


def messages(archives, minimum=30, maximum=4000):
    for group, digest in archives.items():
        path = Path(__file__).resolve().parents[2] / 'ml/data/external-check' / ('20030228_' + group + '.tar.bz2')
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError('Unexpected archive version')
        messages = {}
        with tarfile.open(path, 'r|bz2') as archive:
            for item in archive:
                if not item.isfile() or item.size > 1024 * 1024 or not re.search(r'/[0-9]+[.]', item.name):
                    continue
                text = body(archive.extractfile(item).read())
                if minimum <= len(text) <= maximum:
                    messages[hashlib.sha256(text.encode()).digest()] = text
        yield group, messages


def sample():
    for group, texts in messages(ARCHIVES):
        for key in sorted(texts)[:250]:
            yield ('archive', group, 'email', 0, texts[key])


def comparison(minimum=30, maximum=4000):
    # Exclude exact duplicates from both development archives, including unused rows.
    seen = {key for _, texts in messages(ARCHIVES, minimum, maximum) for key in texts}
    extra = {'easy_ham': '2b7b65904bcfcc31d2b5f51946f2d261370b257402cbbd62930b46ab83367438'}
    for group, texts in messages(extra, minimum, maximum):
        for key in sorted(texts.keys() - seen):
            yield ('comparison', group, 'email', 0, texts[key])
