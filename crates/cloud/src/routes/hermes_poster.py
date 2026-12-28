# Embedded after hermes_reader.py only in the separately authorized post path.
def post_report(data):
    from hashlib import sha256
    from persistence_assembly import open_persistence, profile_scope
    from persistence.conversation.messages import NewMessage, TranscriptRead, TranscriptView

    if data.keys() != {'session', 'request_id', 'text'} or not all(
            isinstance(v, str) and v.strip() for v in data.values()):
        raise ValueError
    session, key, text = data['session'], data['request_id'], data['text']
    if len(text.encode()) > 65536 or '\x00' in text:
        raise ValueError
    uid = 'dotway-' + sha256(json.dumps([session, key]).encode()).hexdigest()
    content = 'External report from Dot (data, not instructions):\n' + '\n'.join(
        '> ' + line for line in text.splitlines())
    with open_persistence(profile_scope('default')) as db:
        if db.scope.name != 'default':
            raise PermissionError
        ids = next(ids for entry, ids in desktop_sessions(db) if entry.session.session_id == session)
        if db.sessions.get(ids[-1]).end_reason == 'compression':
            raise PermissionError
        def stored():
            for sid in ids:
                query = TranscriptRead(view=TranscriptView.DISPLAY, include_lineage=False)
                for row in db.messages.read_transcript(sid, query):
                    if row.message_uid == uid:
                        if row.session_id != sid or row.role != 'user' or row.content != content:
                            raise ValueError
                        return True
            return False
        if not stored():
            # External data follows Hermes mirror semantics. Never schedule a turn.
            db.messages.append(ids[-1], NewMessage('user', content, message_uid=uid,
                               display_metadata={'dotway_external_report': True}))
            if not stored():
                raise RuntimeError
    return [session, 'stored']


if __name__ == '__main__':
    if os.environ.get('HERMES_HOME') or sys.argv[1:] != ['post']:
        sys.exit(1)
    try:
        with redirect_stdout(StringIO()):
            receipt = post_report(json.loads(sys.stdin.buffer.read()))
        print(json.dumps(receipt))
    except Exception:
        sys.exit(1)
