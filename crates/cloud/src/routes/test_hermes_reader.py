"""Synthetic Hermes API only; never open a profile, even when Hermes is installed."""
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace as Row
from unittest.mock import MagicMock, patch

import hermes_reader


def chat(**changes):
    fields = dict(session_id='abc', source='desktop', created_source=None,
                  profile_name=None, hidden=False, archived=False, parent_session_id=None,
                  lineage_kind='none', model_config_corrupt=False, fork_after_row_id=None,
                  end_reason=None, message_count=2, title='Résumé', started_at=1)
    return Row(**{**fields, **changes})


def message(role, content, **changes):
    fields = dict(session_id='abc', role=role, content=content, compressed_summary=False,
                  display_kind=None, reasoning='private', api_content='private')
    return Row(**{**fields, **changes})


class ReaderTest(unittest.TestCase):
    def setUp(self):
        self.api = MagicMock()
        self.db = self.api.open_persistence_reader.return_value.__enter__.return_value
        self.db.read_only = True
        self.db.scope.name = 'default'
        self.listing = self.db.sessions.list_sessions
        self.transcript = self.db.messages.read_transcript
        self.rows(chat())
        modules = patch.dict(sys.modules, {
            'persistence_assembly': self.api,
            'session_rules.user_provenance': Row(
                is_delegation_text=lambda text: False,
                classify_user_row_provenance=lambda m, **kw: Row(
                    human_text='' if kw['is_runtime_text'](m['content']) else m['content'])),
            'session_rules.turns': Row(is_runtime_user_text=lambda text: False),
            'persistence.conversation.sessions': Row(
                SessionQuery=Row, SessionOrder=Row(LAST_ACTIVE='recent'),
                SessionWindow=Row, SessionLineageKind=Row(NONE='none')),
            'persistence.conversation.messages': Row(
                TranscriptRead=Row, TranscriptView=Row(DISPLAY='display')),
        })
        modules.start()
        self.addCleanup(modules.stop)

    def rows(self, *sessions):
        self.listing.return_value = [Row(session=s, last_active=2, preview='private') for s in sessions]

    def invoke(self, request, success=True):
        output = io.StringIO()
        with patch.object(sys, 'stdin', io.StringIO(request)), redirect_stdout(output):
            status = hermes_reader.main()
        if success:
            self.assertEqual(status, 0)
            return json.loads(output.getvalue())
        self.assertNotEqual(status, 0)
        self.assertEqual(output.getvalue(), '')

    def test_only_desktop_metadata(self):
        for source, creator in [('desktop', None), ('gui', None), ('local', 'desktop'), ('local', 'gui')]:
            with self.subTest(source=source, creator=creator):
                self.rows(chat(source=source, created_source=creator))
                self.assertEqual(self.invoke('{"op":"list"}'), [
                    dict(sessionId='abc', title='Résumé', updatedAt='1970-01-01T00:00:02Z')])
        self.assertEqual(self.api.open_persistence_reader.call_args.args, ('default',))
        query, window = self.listing.call_args.args
        self.assertFalse(query.project_compression_tips)
        self.assertFalse(query.include_children)
        self.assertIsNone(window.limit)
        self.transcript.assert_not_called()

    def test_read_checks_current_listing_not_prior_visibility_or_prefix(self):
        self.invoke('{"op":"list"}')
        for change in [dict(source=s) for s in ('cli', 'acp', 'tui', 'telegram', 'local', 'cron')] + [
            dict(created_source='acp'), dict(source='local', created_source='cli'),
            dict(profile_name='work'), dict(hidden=True), dict(archived=True),
            dict(parent_session_id='p'), dict(lineage_kind='branch'), dict(fork_after_row_id=0),
            dict(model_config_corrupt=True), dict(message_count=0),
        ]:
            with self.subTest(change=change):
                self.rows(chat(**change))
                self.assertEqual(self.invoke('{"op":"list"}'), [])
                self.invoke('{"op":"read","session":"abc"}', False)
        self.rows(chat(session_id='abcdef'))
        self.invoke('{"op":"read","session":"abc"}', False)
        self.transcript.assert_not_called()

    def test_display_text_only(self):
        self.transcript.return_value = [
            message('user', '[ASYNC DELEGATION private]'), message('system', 'private'), message('user', 'hello'), message('tool', 'private'),
            message('assistant', [{'type': 'thinking', 'text': 'private'},
                                  {'type': 'text', 'text': 'hi'}]),
            message('user', 'private', compressed_summary=True),
            message('assistant', 'private', display_kind='internal')]
        self.assertEqual(self.invoke('{"op":"read","session":"abc"}'), ['hello', 'hi'])
        session, request = self.transcript.call_args.args
        self.assertEqual((session, request.view, request.include_lineage), ('abc', 'display', False))
        self.transcript.return_value.append(message('user', 'private', session_id='other'))
        self.invoke('{"op":"read","session":"abc"}', False)

    def test_compressed_chain_rechecks_every_child(self):
        self.rows(chat(end_reason='compression'))
        self.db.lineage.chain.return_value = ('abc', 'tip')
        self.db.lineage.resume_lineage_ids.return_value = ('abc', 'tip')
        self.db.lineage.is_compression_child.return_value = True
        self.db.sessions.get.return_value = chat(session_id='tip', parent_session_id='abc')
        self.transcript.side_effect = lambda sid, req: [message('assistant', sid, session_id=sid)]
        request = '{"op":"read","session":"abc"}'
        self.assertEqual(self.invoke(request), ['abc', 'tip'])
        self.db.sessions.get.return_value.hidden = True
        self.invoke(request, False)
        self.assertEqual(self.invoke('{"op":"list"}'), [])

    def test_closed_on_bad_input_or_store_failure(self):
        for request in ('invalid', '[]', '{"op":"list","profile":"work"}', '{"op":"write"}',
                        '{"op":"read"}', '{"op":"read","session":1}', '{"op":"read","session":" "}'):
            self.invoke(request, False)
        self.api.open_persistence_reader.assert_not_called()
        self.db.scope.name = 'work'
        self.invoke('{"op":"list"}', False)
        self.listing.assert_not_called()
        self.db.scope.name = 'default'
        self.listing.side_effect = RuntimeError('private')
        self.invoke('{"op":"list"}', False)


if __name__ == '__main__':
    unittest.main()