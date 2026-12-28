"""One JSON request per process. No profile, store path or query from callers."""
import json
import os
import sys
from contextlib import redirect_stdout
from datetime import datetime, timezone
from io import StringIO


# Hermes' gui policy and desktop surface name the same chats. Managed local
# sessions require explicit creation provenance; 'local' alone is ambiguous.
DESKTOP = ('desktop', 'gui')


def desktop_sessions(db):
    from persistence.conversation.sessions import (
        SessionLineageKind, SessionOrder, SessionQuery, SessionWindow,
    )

    query = SessionQuery(
        sources=(*DESKTOP, 'local'), local_created_sources=DESKTOP,
        order=SessionOrder.LAST_ACTIVE, min_message_count=1,
        include_children=False, include_subagents=False, include_archived=False,
        include_hidden=False, project_compression_tips=False,
    )
    for entry in db.sessions.list_sessions(
        query, SessionWindow(limit=None), compact_rows=True, include_preview=False,
    ):
        s = entry.session
        if s.source == 'local':
            if s.created_source not in DESKTOP:
                continue
        elif s.source not in DESKTOP or s.created_source not in (None, *DESKTOP):
            continue
        # Hermes' normal picker still includes branches and reset children.
        if (s.parent_session_id is not None or s.lineage_kind != SessionLineageKind.NONE
                or s.fork_after_row_id is not None or s.model_config_corrupt
                or s.hidden or s.archived or s.message_count < 1
                or s.profile_name not in (None, 'default')):
            continue
        ids = (s.session_id,)
        if s.end_reason == 'compression':
            ids = tuple(db.lineage.chain(s.session_id))
            if (not ids or ids[0] != s.session_id or len(set(ids)) != len(ids)
                    or tuple(db.lineage.resume_lineage_ids(ids[-1])) != ids):
                continue
            if not all(valid_child(db, parent, sid) for parent, sid in zip(ids, ids[1:])):
                continue
        yield entry, ids


def valid_child(db, parent, sid):
    child = db.sessions.get(sid)
    return (child is not None and child.session_id == sid and child.parent_session_id == parent
            and not child.hidden and not child.archived and not child.model_config_corrupt
            and child.fork_after_row_id is None and child.profile_name in (None, 'default')
            and ((child.source in DESKTOP and child.created_source in (None, *DESKTOP))
                 or (child.source == 'local' and child.created_source in DESKTOP))
            and db.lineage.is_compression_child(child))


def conversation(db, ids):
    for sid in ids:
        yield from transcript(db, sid)


def transcript(db, session):
    from persistence.conversation.messages import TranscriptRead, TranscriptView

    request = TranscriptRead(view=TranscriptView.DISPLAY, include_lineage=False)
    for row in db.messages.read_transcript(session, request):
        if row.session_id != session:
            raise PermissionError
        if (row.role not in ('user', 'assistant') or row.compressed_summary
                or row.display_kind not in (None, '')):
            continue
        content = row.content
        if isinstance(content, list):
            content = '\n'.join(
                part['text'] for part in content
                if isinstance(part, dict) and part.get('type') == 'text'
                and isinstance(part.get('text'), str)
            )
        if not isinstance(content, str) or not content.strip():
            continue
        if row.role == 'user':
            from session_rules.user_provenance import classify_user_row_provenance, is_delegation_text
            from session_rules.turns import is_runtime_user_text
            content = classify_user_row_provenance(
                {'role': 'user', 'content': content, 'display_metadata': getattr(row, 'display_metadata', None)},
                is_context_summary=lambda m: False, content_to_text=str,
                is_runtime_text=lambda t: is_runtime_user_text(t) or is_delegation_text(t)
                or t.lstrip().startswith(('[System:', '[CONTEXT COMPACTION', '[ASYNC DELEGATION')),
            ).human_text
            if not content or not content.strip():
                continue
        yield content


def metadata(entry):
    s = entry.session
    stamp = entry.last_active if entry.last_active is not None else s.started_at
    updated = datetime.fromtimestamp(stamp, timezone.utc).isoformat().replace('+00:00', 'Z')
    return {'sessionId': s.session_id, 'title': s.title or '', 'updatedAt': updated}


def execute(request):
    if request == {'op': 'list'}:
        session = None
    elif (isinstance(request, dict) and request.keys() == {'op', 'page'}
          and request['op'] == 'batch' and type(request['page']) is int
          and 0 <= request['page'] <= 0xffffffff):
        session = None
    elif (isinstance(request, dict) and request.keys() == {'op', 'session'}
          and request['op'] == 'read' and isinstance(request['session'], str)
          and request['session'].strip()):
        session = request['session']
    else:
        raise ValueError

    from persistence_assembly import open_persistence_reader

    with open_persistence_reader('default', record_init_error=False) as db:
        if not db.read_only or db.scope.name != 'default':
            raise PermissionError
        entries = desktop_sessions(db)
        if request['op'] == 'batch':
            histories = []
            budget = 4 * 1024 * 1024
            for offset, (entry, ids) in enumerate(entries):
                if offset < request['page']:
                    continue
                if len(histories) == 32:
                    return [histories, offset, None]
                sid = entry.session.session_id
                chunks = []
                histories.append((sid, chunks))
                for text in conversation(db, ids):
                    budget -= len(json.dumps(text)) + 1
                    if budget < 0:
                        # Retry this chat with a fresh budget unless it alone
                        # exhausts the limit. Mark oversized history explicitly.
                        if len(histories) > 1:
                            return [histories[:-1], offset, None]
                        return [histories, offset + 1, sid]
                    chunks.append(text)
            return [histories, None, None]
        if session is None:
            return [metadata(entry) for entry, ids in entries]
        # Never resolve aliases/prefixes or rely on a previous list request.
        for entry, ids in entries:
            if entry.session.session_id == session:
                return list(conversation(db, ids))
        raise PermissionError


def main():
    try:
        # Keep package diagnostics and partial results off the JSON channel.
        with redirect_stdout(StringIO()):
            result = execute(json.load(sys.stdin))
            payload = json.dumps(result, allow_nan=False, separators=(',', ':'))
        print(payload)
        return 0
    except Exception:
        return 1


if __name__ == '__main__' and len(sys.argv) == 1:
    # Hermes resolves even the 'default' root relative to HERMES_HOME.
    if os.environ.get('HERMES_HOME'):
        sys.exit(1)
    sys.stdin.reconfigure(encoding='utf-8')
    sys.exit(main())