# -*- coding: utf-8 -*-
import pytest
from pathlib import Path
from mitreattack.stix20 import MitreAttackData
from pickup_with_no_color import LayerParser


class TestLayerParser:
    @pytest.fixture
    def project_root(self, request):
        return Path(request.config.rootdir)

    @pytest.fixture
    def json_file(self, project_root):
        return project_root / "examples" / "l3-ent.json"

    @pytest.fixture
    def mitre_attack_data_container(self, project_root):
        return {
            "enterprise-attack": MitreAttackData(
                str(project_root / "cti" / "enterprise-attack" / "enterprise-attack.json")),
            "mobile-attack": MitreAttackData(str(project_root / "cti" / "mobile-attack" / "mobile-attack.json"))
        }

    @pytest.fixture
    def sut(self, json_file, mitre_attack_data_container):
        return LayerParser(json_file, mitre_attack_data_container)

    def test__pickup_colored_ids(self, sut):
        layer = sut._load_layer(sut._json_file)
        actual = sut._pickup_colored_ids(layer)
        assert 57 == len(actual)
        assert isinstance(actual, set)

    def test_pickup_techniques_with_no_colored(self, sut):
        output_file = Path("~/work/output/not_colored.csv").expanduser().resolve()
        actual = sut.pickup_techniques_with_no_colored(output_file)
        assert "" == actual
