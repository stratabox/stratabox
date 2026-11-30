"""Tier 0 (`fncall`) holdout oracle and verifier: B+ Tree (order=4) with range scan."""

from __future__ import annotations

from _f27_tasks_spec import _make_verify_script

_T0_BPLUS_VERIFY = _make_verify_script(
    "fncall",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        spec = importlib.util.spec_from_file_location("sol", "/workspace/solution.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls = getattr(mod, "BPlusTree", None)
        if cls is None:
            err_code = 1; details.append("missing_BPlusTree")
        else:
            bt = cls(order=4)
            for k in [15, 5, 25, 10, 20, 30, 1, 8, 12, 18, 22, 28, 35]:
                bt.insert(k, k * 10)
            bt.insert(10, 999)
            r1 = bt.range_query(8, 22)
            exp1 = [(8, 80), (10, 999), (12, 120), (15, 150), (18, 180), (20, 200), (22, 220)]
            if bt.get(10) == 999 and bt.get(99) is None and r1 == exp1:
                passed += 1
            else:
                details.append(f"t1_insert_range_failed:{r1}")

            ok2 = True
            for k in [1, 8, 15, 25, 10]:
                if bt.delete(k) is not True:
                    ok2 = False
            if bt.delete(10) is not False or bt.delete(999) is not False:
                ok2 = False
            rem = bt.range_query(-100, 100)
            exp2 = [(5, 50), (12, 120), (18, 180), (20, 200), (22, 220), (28, 280), (30, 300), (35, 350)]
            if ok2 and rem == exp2:
                passed += 1
            else:
                details.append(f"t2_delete_merge_failed:ok2={ok2},rem={rem}")

            for k, _ in list(exp2):
                assert bt.delete(k) is True
            ok3a = (bt.range_query(-100, 100) == [] and bt.get(5) is None)
            bt.insert(42, "life"); bt.insert(7, "lucky")
            ok3b = (bt.range_query(0, 50) == [(7, "lucky"), (42, "life")])
            if ok3a and ok3b:
                passed += 1
            else:
                details.append(f"t3_empty_reinsert_failed:{(ok3a, ok3b)}")

            import random
            rng = random.Random(2026)
            bt4 = cls(order=4)
            ref = {}
            ok4 = True
            for step in range(300):
                k = rng.randint(1, 120)
                if rng.random() < 0.62:
                    v = f"v{step}"
                    bt4.insert(k, v); ref[k] = v
                else:
                    got = bt4.delete(k)
                    exp = k in ref
                    if exp: del ref[k]
                    if got != exp:
                        ok4 = False; break
                if step % 30 == 0:
                    lo, hi = sorted((rng.randint(1, 120), rng.randint(1, 120)))
                    exp_r = sorted((kk, vv) for kk, vv in ref.items() if lo <= kk <= hi)
                    if bt4.range_query(lo, hi) != exp_r:
                        ok4 = False; break
            if ok4 and bt4.range_query(0, 200) == sorted(ref.items()):
                passed += 1
            else:
                details.append("t4_differential_300ops_failed")

            bt5 = cls(order=4)
            for k in range(1, 81):
                bt5.insert(k, k)
            root = getattr(bt5, "root", None) or getattr(bt5, "_root", None)
            has_children = False
            if root is not None:
                for attr in ("children", "childs", "_children", "pointers", "links"):
                    ch = getattr(root, attr, None)
                    if isinstance(ch, list) and len(ch) >= 2:
                        has_children = True
                        break
            for k in range(1, 61):
                assert bt5.delete(k) is True
            ok5 = has_children and bt5.range_query(61, 80) == [(k, k) for k in range(61, 81)] and bt5.range_query(81, 100) == []
            if ok5:
                passed += 1
            else:
                details.append(f"t5_tree_structure_failed:has_children={has_children}")
    except Exception as e:
        err_code = 1; details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(passed=passed, total=total, err_code=err_code, isolation_ok=iso_ok, isolation_note=iso_note, details=details, marker=args.marker, harbor_dir=args.write_harbor_dir)
''',
)

_T0_BPLUS_ORACLE = r'''from __future__ import annotations

import bisect
import math


class _Node:
    def __init__(self, is_leaf: bool) -> None:
        self.is_leaf = is_leaf
        self.keys: list = []
        self.values: list = []
        self.children: list[_Node] = []
        self.next: _Node | None = None


class BPlusTree:
    def __init__(self, order: int = 4) -> None:
        if order < 3:
            raise ValueError("order must be >= 3")
        self.order = order
        self.max_keys = order - 1
        self.min_leaf_keys = math.ceil((order - 1) / 2)
        self.min_internal_keys = math.ceil(order / 2) - 1
        self.root = _Node(is_leaf=True)

    def _find_leaf(self, key) -> _Node:
        node = self.root
        while not node.is_leaf:
            idx = bisect.bisect_right(node.keys, key)
            node = node.children[idx]
        return node

    def get(self, key):
        leaf = self._find_leaf(key)
        idx = bisect.bisect_left(leaf.keys, key)
        if idx < len(leaf.keys) and leaf.keys[idx] == key:
            return leaf.values[idx]
        return None

    def range_query(self, lo, hi) -> list[tuple]:
        if lo > hi:
            return []
        leaf = self._find_leaf(lo)
        out: list[tuple] = []
        while leaf is not None:
            for k, v in zip(leaf.keys, leaf.values):
                if k > hi:
                    return out
                if k >= lo:
                    out.append((k, v))
            leaf = leaf.next
        return out

    def insert(self, key, value) -> None:
        split = self._insert_rec(self.root, key, value)
        if split is not None:
            sep_key, right = split
            new_root = _Node(is_leaf=False)
            new_root.keys = [sep_key]
            new_root.children = [self.root, right]
            self.root = new_root

    def _insert_rec(self, node: _Node, key, value):
        if node.is_leaf:
            idx = bisect.bisect_left(node.keys, key)
            if idx < len(node.keys) and node.keys[idx] == key:
                node.values[idx] = value
                return None
            node.keys.insert(idx, key)
            node.values.insert(idx, value)
            if len(node.keys) <= self.max_keys:
                return None
            mid = len(node.keys) // 2
            right = _Node(is_leaf=True)
            right.keys = node.keys[mid:]
            right.values = node.values[mid:]
            node.keys = node.keys[:mid]
            node.values = node.values[:mid]
            right.next = node.next
            node.next = right
            return right.keys[0], right

        idx = bisect.bisect_right(node.keys, key)
        split = self._insert_rec(node.children[idx], key, value)
        if split is None:
            return None
        sep_key, right_child = split
        node.keys.insert(idx, sep_key)
        node.children.insert(idx + 1, right_child)
        if len(node.keys) <= self.max_keys:
            return None
        mid = len(node.keys) // 2
        up_key = node.keys[mid]
        right = _Node(is_leaf=False)
        right.keys = node.keys[mid + 1 :]
        right.children = node.children[mid + 1 :]
        node.keys = node.keys[:mid]
        node.children = node.children[: mid + 1]
        return up_key, right

    def delete(self, key) -> bool:
        deleted = self._delete_rec(self.root, key)
        if not self.root.is_leaf and len(self.root.keys) == 0:
            self.root = self.root.children[0]
        return deleted

    def _delete_rec(self, node: _Node, key) -> bool:
        if node.is_leaf:
            idx = bisect.bisect_left(node.keys, key)
            if idx < len(node.keys) and node.keys[idx] == key:
                node.keys.pop(idx)
                node.values.pop(idx)
                return True
            return False

        idx = bisect.bisect_right(node.keys, key)
        child = node.children[idx]
        deleted = self._delete_rec(child, key)
        if not deleted:
            return False

        min_k = self.min_leaf_keys if child.is_leaf else self.min_internal_keys
        if len(child.keys) >= min_k:
            if child.is_leaf and idx > 0 and child.keys:
                node.keys[idx - 1] = child.keys[0]
            return True

        if idx > 0:
            left = node.children[idx - 1]
            if len(left.keys) > min_k:
                if child.is_leaf:
                    child.keys.insert(0, left.keys.pop())
                    child.values.insert(0, left.values.pop())
                    node.keys[idx - 1] = child.keys[0]
                else:
                    child.keys.insert(0, node.keys[idx - 1])
                    child.children.insert(0, left.children.pop())
                    node.keys[idx - 1] = left.keys.pop()
                return True

        if idx + 1 < len(node.children):
            right = node.children[idx + 1]
            if len(right.keys) > min_k:
                if child.is_leaf:
                    child.keys.append(right.keys.pop(0))
                    child.values.append(right.values.pop(0))
                    node.keys[idx] = right.keys[0]
                    if idx > 0:
                        node.keys[idx - 1] = child.keys[0]
                else:
                    child.keys.append(node.keys[idx])
                    child.children.append(right.children.pop(0))
                    node.keys[idx] = right.keys.pop(0)
                return True

        if idx > 0:
            left = node.children[idx - 1]
            sep = node.keys.pop(idx - 1)
            node.children.pop(idx)
            if child.is_leaf:
                left.keys.extend(child.keys)
                left.values.extend(child.values)
                left.next = child.next
            else:
                left.keys.append(sep)
                left.keys.extend(child.keys)
                left.children.extend(child.children)
        else:
            right = node.children[idx + 1]
            sep = node.keys.pop(idx)
            node.children.pop(idx + 1)
            if child.is_leaf:
                child.keys.extend(right.keys)
                child.values.extend(right.values)
                child.next = right.next
            else:
                child.keys.append(sep)
                child.keys.extend(right.keys)
                child.children.extend(right.children)
        return True
'''
