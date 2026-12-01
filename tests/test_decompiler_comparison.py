from types import SimpleNamespace

from tools.benchmark.compare_decompilers import rendered_gotos, seh_source_anchors


def test_rendered_gotos_ignores_comments_literals_and_identifiers():
    source = r'''
    /* goto ignored; */
    if (value) goto done;
    const char *message = "\" goto ignored; //";
    int gotos = 0; // goto ignored;
    switch (value) { case 4: goto done; }
    done: return '\'';
    '''
    assert rendered_gotos(source) == 2


def test_unterminated_comment_and_string_are_ignored():
    assert rendered_gotos('goto done; /* goto ignored;') == 1
    assert rendered_gotos('goto done; "unterminated goto ignored;') == 1


def test_seh_anchors_require_file_backed_executable_addresses():
    section = SimpleNamespace(
        contains_rva=lambda rva: 0x1000 <= rva < 0x1200,
        vaddr=0x1000, executable=True, raw_ptr=0x200, raw_size=0x100,
    )
    pe = SimpleNamespace(sections=[section], size=0x300)
    disassembly = {"seh": {"scopes": [
        {"begin_rva": 0x1000, "end_rva": 0x1010, "action": {
            "kind": "except", "filter_rva": 0x1020, "landing_rva": 0x1080,
        }},
        {"begin_rva": 0x1010, "end_rva": 0x1050, "action": {
            "kind": "finally", "funclet_rva": 0x1100,
        }},
    ]}}
    assert seh_source_anchors(disassembly, pe) == {0x1000, 0x1010, 0x1020, 0x1080}
    assert not seh_source_anchors({}, pe)
