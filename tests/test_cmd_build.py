"""Tests for hashcat/john argv construction.

A wrong flag here makes cracking fail silently — a live run rarely catches it,
so the layout is pinned explicitly.
"""
from hashcracker.crack import build_hashcat_cmd, build_john_cmd


def _after(cmd, flag):
    """The argument that follows ``flag`` in ``cmd``."""
    return cmd[cmd.index(flag) + 1]


class TestHashcatCmd:
    def test_dictionary_minimal(self):
        cmd = build_hashcat_cmd('h.txt', 'out', 0, 'rockyou.txt',
                                show_progress=False)
        assert cmd[0] == 'hashcat'
        assert _after(cmd, '-m') == '0'
        assert _after(cmd, '-a') == '0'
        # hash file precedes the wordlist, which is positional and last of the two
        assert cmd.index('h.txt') < cmd.index('rockyou.txt')
        assert _after(cmd, '-o') == 'out'
        assert _after(cmd, '--outfile-format') == '2'
        assert '--potfile-disable' in cmd and '--quiet' in cmd

    def test_mode_is_stringified(self):
        # NTLM is mode 1000; an int here would make Popen raise.
        cmd = build_hashcat_cmd('h', 'o', 1000, 'w', show_progress=False)
        assert _after(cmd, '-m') == '1000'
        assert all(isinstance(a, str) for a in cmd)

    def test_mask_attack_takes_mask_not_wordlist(self):
        cmd = build_hashcat_cmd('h', 'o', 0, 'rockyou.txt', attack_mode=3,
                                mask='?d?d?d?d', show_progress=False)
        assert '?d?d?d?d' in cmd
        assert 'rockyou.txt' not in cmd  # wordlist ignored in mask mode

    def test_dictionary_ignores_mask(self):
        cmd = build_hashcat_cmd('h', 'o', 0, 'w', attack_mode=0,
                                mask='?d?d', show_progress=False)
        assert '?d?d' not in cmd

    def test_rules_file_passed_through(self):
        cmd = build_hashcat_cmd('h', 'o', 0, 'w', rules_file='best64.rule',
                                show_progress=False)
        assert _after(cmd, '-r') == 'best64.rule'

    def test_no_rules_no_flag(self):
        cmd = build_hashcat_cmd('h', 'o', 0, 'w', show_progress=False)
        assert '-r' not in cmd

    def test_device_args_and_session_and_extra(self):
        cmd = build_hashcat_cmd('h', 'o', 0, 'w', device_args=['-D', '1'],
                                session_name='job1', show_progress=False,
                                extra_args=['-w', '3'])
        assert _after(cmd, '-D') == '1'
        assert _after(cmd, '--session') == 'job1'
        assert cmd[-2:] == ['-w', '3']  # extra args last

    def test_progress_flags_only_when_enabled(self):
        on = build_hashcat_cmd('h', 'o', 0, 'w', show_progress=True)
        off = build_hashcat_cmd('h', 'o', 0, 'w', show_progress=False)
        assert '--status' in on and '--status-timer=5' in on
        assert '--status' not in off

    def test_combinator_mode_keeps_wordlist(self):
        cmd = build_hashcat_cmd('h', 'o', 0, 'w', attack_mode=1,
                                show_progress=False)
        assert 'w' in cmd

    def test_progress_is_on_by_default(self):
        # Matches the live callers, which rely on the default.
        assert '--status' in build_hashcat_cmd('h', 'o', 0, 'w')


class TestJohnCmd:
    def test_jumbo_with_format(self):
        cmd = build_john_cmd('john', 'h.txt', 'rockyou.txt',
                             john_format='Raw-MD5', is_jumbo=True)
        assert cmd[0] == 'john'
        assert '--format=Raw-MD5' in cmd
        assert '--wordlist=rockyou.txt' in cmd

    def test_basic_build_drops_format(self):
        cmd = build_john_cmd('john', 'h', 'w', john_format='Raw-MD5',
                             is_jumbo=False)
        assert not any(a.startswith('--format') for a in cmd)

    def test_basic_build_drops_rules(self):
        cmd = build_john_cmd('john', 'h', 'w', is_jumbo=False, rules=True)
        assert '--rules' not in cmd

    def test_rules_only_on_jumbo(self):
        cmd = build_john_cmd('john', 'h', 'w', is_jumbo=True, rules=True)
        assert '--rules' in cmd

    def test_no_format_when_none(self):
        cmd = build_john_cmd('john', 'h', 'w', john_format=None, is_jumbo=True)
        assert not any(a.startswith('--format') for a in cmd)

    def test_defaults_assume_jumbo_without_rules(self):
        # Live callers rely on these defaults (is_jumbo=True, rules=False).
        cmd = build_john_cmd('john', 'h', 'w', john_format='NT')
        assert '--format=NT' in cmd
        assert '--rules' not in cmd
