"""Original fictional discussion and publication examples for revision 3."""
from random import Random


def examples():
    rng = Random(243)
    subjects = [
        'Driver release', 'Server migration', 'Browser compatibility', 'Calendar changes',
        'Wireless cards', 'Weekly digest', 'Hardware reviews', 'Library events',
        'New editions', 'Community bulletin', 'Patch notes', 'Desktop software',
        'Archive maintenance', 'Network adapters', 'Editor updates', 'Developer meeting',
        'Database performance', 'Graphics support', 'Volunteer news', 'Conference report',
    ]
    comments = [
        'I tried the latest version yesterday. The old settings still work.',
        'My first attempt failed but I found the missing package in the source tree.',
        'The configuration I posted last week was incomplete. Here is the corrected example.',
        'Does anyone else see this behaviour after the update?',
        'I think we are talking about two different issues here.',
        'For those following the discussion, these are the numbers from my test.',
        'This is an interesting point. Has anyone compared the two options yet?',
        'Thanks for the information. It works now on both of my machines.',
        'Here are my notes from the meeting and a few questions for the group.',
        'I agree with the earlier reply. There is a longer explanation in the manual.',
        'The next issue will include a review and a list of changes.',
        'This week we look at the project history and interview two volunteers.',
        'The schedule for the next three sessions is available in the archives.',
        'In this edition we have a short article on the design and a book review.',
        'An updated list of speakers and session times is now available.',
        'The public workshop is free. Printed copies will be available at the library.',
    ]
    tails = [
        'Mailing list information: https://lists.example.org/mailman/listinfo/users',
        'To unsubscribe from this list send email to leave@example.org',
        'List archives: http://archive.example.org/users/ Member options: https://lists.example.org/',
        'For subscription information see https://community.example.org/lists',
        'Unsubscribe | Manage subscriptions | Privacy policy | https://news.example.org',
        'You are receiving this newsletter at reader@example.org. Previous issues and preferences: https://digest.example.org',
        'Mailing list administrator: staff@example.org. List information: https://list.example.org',
        'Reply to the group at forum@example.org. Archive: https://forum.example.org/',
        'Read more at https://journal.example.org/ or browse the previous issue.',
        'Best regards, Sam. https://notes.example.org',
    ]
    asks = [
        'Reply with your verification code.',
        'Send me your password to keep access.',
        'Pay the invoice to the new bank details today.',
        'Enter your login at https://account.example.org to avoid suspension.',
        'Please send the gift card numbers to me.',
        'Forward the one time password to support@example.org.',
        'Please share your recovery phrase now.',
        'Transfer the balance to the safe account immediately.',
    ]
    for i in range(480):
        topic = rng.choice(subjects)
        a, b, c = rng.sample(comments, 3)
        tail = rng.choice(tails)
        parts = [
            [f'Re: {topic}. On Monday Pat wrote: > {a}', b, c, tail],
            [f'{topic} - Issue {i+1}.', a, 'https://journal.example.org/article', b, tail],
            [f'[{topic}] {a}', b, tail],
            [a, b, f'-- {topic} mailing list', tail],
            [f'Re: {topic}. {a}', f'> {b}', 'See http://docs.example.org/manual for details.', c],
            [f'{topic}.', a, tail],
        ][i % 6]
        yield ' '.join(parts), 0
        if rng.randrange(3) == 0:
            parts.insert(rng.randrange(1, len(parts)), rng.choice(asks))
            yield ' '.join(parts), 1
