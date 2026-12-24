import time

import pytest

from wiqa import mass
from wiqa.context import RequestInputs


class CountedStrings(list):
    walks = 0

    def __iter__(self):
        self.walks += 1
        return super().__iter__()


def test_release_form_fields_merge_without_rescanning_history():
    strings = CountedStrings(['initial'])
    inputs = RequestInputs(strings=strings)
    started = time.perf_counter()
    for n in range(5000):
        inputs.add_form([(f'f{n}', f'v{n}')])
    print(f'5000 form parts: {(time.perf_counter() - started) * 1000:.3f} ms; history walks: {strings.walks}')
    assert strings.walks <= 1
    assert len(inputs.mass_pairs) == 5000
    assert set(inputs.strings) >= {'initial', 'f0', 'v0', 'f4999', 'v4999'}


@pytest.mark.parametrize('change', [
    lambda values: values.__setitem__(slice(None), ['new']),
    lambda values: values.__delitem__(slice(None)),
    lambda values: values.clear(),
    lambda values: values.pop(),
    lambda values: values.remove('initial'),
    lambda values: values.__imul__(0),
])
def test_release_form_index_tracks_list_mutations(change):
    inputs = RequestInputs(strings=['initial'])
    inputs.add_form([('one', 'value')])
    change(inputs.strings)
    inputs.add_form([('again', 'initial')])
    assert 'initial' in inputs.strings


def test_release_form_index_tracks_replaced_strings():
    inputs = RequestInputs(strings=['initial'])
    inputs.add_form([('one', 'value')])
    inputs.strings = ['new', 'other', 'same-length']
    inputs.add_form([('again', 'initial')])
    assert 'initial' in inputs.strings
