"""COR-10: group membership epoch, removal, and stale content rejection."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import protocol


class TestCorGroupEpoch(unittest.TestCase):
    def setUp(self):
        import client_gui

        self.m = client_gui.Messenger()
        self.m.username = "alice"
        self.m.state = {"tofu": {}, "chats": {}, "seen": []}

    def _group(self, members, creator="alice", epoch=1):
        gid = protocol.new_group_id()
        cid = f"grp:{gid}"
        self.m.state["chats"][cid] = {
            "type": "group",
            "group_id": gid,
            "title": "G",
            "members": list(members),
            "membership_epoch": epoch,
            "creator": creator,
            "messages": [],
            "updated": 0,
        }
        return gid, cid

    def test_stale_epoch_update_ignored(self):
        gid, cid = self._group(["alice", "bob"], epoch=3)
        inner = {
            "kind": "group",
            "event": "update",
            "group_id": gid,
            "title": "G",
            "members": ["alice", "bob", "eve"],
            "membership_epoch": 2,
            "text": "",
        }
        self.m._ingest_group("alice", inner, "rsa")
        self.assertEqual(self.m.state["chats"][cid]["members"], ["alice", "bob"])
        self.assertEqual(self.m.state["chats"][cid]["membership_epoch"], 3)

    def test_stale_message_epoch_ignored(self):
        gid, cid = self._group(["alice", "bob"], epoch=2)
        inner = {
            "kind": "group",
            "event": "message",
            "group_id": gid,
            "title": "G",
            "members": ["alice", "bob"],
            "membership_epoch": 1,
            "text": "old",
        }
        self.m._ingest_group("bob", inner, "rsa")
        self.assertEqual(self.m.state["chats"][cid]["messages"], [])

    def test_current_epoch_message_accepted(self):
        gid, cid = self._group(["alice", "bob"], epoch=2)
        inner = {
            "kind": "group",
            "event": "message",
            "group_id": gid,
            "title": "G",
            "members": ["alice", "bob"],
            "membership_epoch": 2,
            "text": "hello",
        }
        self.m._ingest_group("bob", inner, "rsa")
        self.assertEqual(self.m.state["chats"][cid]["messages"][-1]["text"], "hello")

    def test_removal_marks_left_and_blocks_content(self):
        gid, cid = self._group(["alice", "bob", "carol"], creator="bob", epoch=1)
        # Alice receives creator removal update omitting alice.
        inner = {
            "kind": "group",
            "event": "update",
            "group_id": gid,
            "title": "G",
            "members": ["bob", "carol"],
            "membership_epoch": 2,
            "text": "",
        }
        self.m._ingest_group("bob", inner, "rsa")
        chat = self.m.state["chats"][cid]
        self.assertTrue(chat.get("left"))
        self.assertEqual(chat["membership_epoch"], 2)
        # Further messages ignored.
        msg = {
            "kind": "group",
            "event": "message",
            "group_id": gid,
            "title": "G",
            "members": ["bob", "carol"],
            "membership_epoch": 2,
            "text": "secret",
        }
        before = len(chat["messages"])
        self.m._ingest_group("bob", msg, "rsa")
        self.assertEqual(len(chat["messages"]), before)

    def test_remove_from_group_advances_epoch(self):
        gid, cid = self._group(["alice", "bob", "carol"], creator="alice", epoch=1)
        self.m.active_chat = cid
        sent = []

        def fake_lookup(username, trust_if_new=True):
            return {
                "ok": True,
                "username": protocol.normalize_username(username),
                "public_keys": {"rsa": "x"},
                "fingerprint": "00",
            }

        def fake_send(to_user, plaintext, scheme=None, **kwargs):
            sent.append((to_user, protocol.parse_inner(plaintext), scheme))
            return {"ok": True}

        self.m.lookup = fake_lookup
        self.m._send_envelope = fake_send
        ok = self.m.remove_from_group("carol")
        self.assertTrue(ok.get("ok"), ok)
        self.assertEqual(ok["membership_epoch"], 2)
        self.assertEqual(self.m.state["chats"][cid]["members"], ["alice", "bob"])
        self.assertTrue(any(p.get("membership_epoch") == 2 for _u, p, _s in sent))

    def test_pack_parse_roundtrip_epoch(self):
        gid = protocol.new_group_id()
        packed = protocol.pack_group(
            gid, "T", ["alice", "bob"], "hi", event="message", membership_epoch=4
        )
        inner = protocol.parse_inner(packed)
        self.assertEqual(inner["membership_epoch"], 4)
        self.assertEqual(inner["members"], ["alice", "bob"])


if __name__ == "__main__":
    unittest.main()
