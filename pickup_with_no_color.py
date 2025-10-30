# -*- coding: utf-8 -*-
import json
from pathlib import Path
from mitreattack.navlayers import Layer
import csv

from mitreattack.stix20 import MitreAttackData


class LayerParser:
    FIELD_NAMES = [
        "ID",
        "STIX ID",
        "name",
        "description",
        "url",
        "created",
        "last modified",
        "domain",
        "version",
        "tactics",
        "detection",
        "platforms",
        "data sources",
        "is sub - technique",
    ]

    def __init__(self, json_file, mitre_attack_data_container):
        self._mitre_attack_data_container = mitre_attack_data_container
        self._json_file = Path(json_file).expanduser().resolve()

    def pickup_techniques_with_no_colored(self, output_file_path):
        output_file = Path(output_file_path).expanduser().resolve()
        output_file.parent.mkdir(parents=True, exist_ok=True)

        layer = self._load_layer(self._json_file)
        domain = self._layer_domain(layer)
        pickup_colored_ids = self._pickup_colored_ids(layer)
        all_techniques = self._all_techniques(domain)
        mitre_and_stix_ids = self._pickup_technique_mitre_and_stix_ids(all_techniques)
        all_technique_ids = set(mitre_and_stix_ids.keys())
        no_colored_technique_ids = self._no_colored_technique_ids(pickup_colored_ids, all_technique_ids)
        parsed = self._add_info(no_colored_technique_ids, all_techniques, mitre_and_stix_ids)
        self._to_csv(parsed, output_file)

    def _add_info(self, no_colored_technique_ids, all_techniques, mitre_and_stix_ids):
        parsed = []

        for no_colored_technique_id in no_colored_technique_ids:
            stix_id = mitre_and_stix_ids[no_colored_technique_id]
            technique = None

            for t in all_techniques:
                if t.id == stix_id:
                    technique = t
                    break

            parsed.append(self._parse(technique))

        return parsed

    def _to_csv(self, parsed, output_file):
        fieldnames = self.FIELD_NAMES

        with open(output_file, "w", newline="", encoding="utf-8") as f:
            csv_writer = csv.DictWriter(f, fieldnames)
            csv_writer.writeheader()
            csv_writer.writerows(parsed)

        return parsed

    def _parse(self, technique):
        return {
            "ID": self._get_attack_id(technique.external_references),
            "STIX ID": technique.id,
            "name": technique.name,
            "description": technique.description,
            "url": self._get_technique_url(technique.external_references),
            "created": technique.created,
            "last modified": technique.modified,
            "domain": technique.x_mitre_domains,
            "version": technique.x_mitre_version,
            "tactics": self._get_tactics(technique.kill_chain_phases),
            "detection": technique.x_mitre_detection,
            "platforms": technique.x_mitre_platforms,
            "data sources": technique.get("x_mitre_data_sources"),
            "is sub - technique": technique.x_mitre_is_subtechnique,
        }


    @staticmethod
    def _get_technique_url(external_references):
        technique_url = None

        for external_reference in external_references:
            match external_reference.source_name:
                case "mitre-attack":
                    technique_url = external_reference.url
                    break
                case _:
                    continue

        if technique_url is None:
            raise ValueError(f"can't find attack_id. {external_references}")

        return technique_url


    @staticmethod
    def _get_tactics(kill_chain_phases):
        phase_names = []

        for kill_chain_phase in kill_chain_phases:
            match kill_chain_phase.kill_chain_name:
                case "mitre-attack":
                    phase_names.append(kill_chain_phase.phase_name)

        return phase_names

    @staticmethod
    def _no_colored_technique_ids(pickup_colored_ids, all_technique_ids):
        return sorted(list(all_technique_ids - pickup_colored_ids))

    @staticmethod
    def _get_attack_id(external_references):
        attack_id = None

        for external_reference in external_references:
            match external_reference.source_name:
                case "mitre-attack":
                    attack_id = external_reference.external_id
                    break
                case _:
                    continue

        if attack_id is None:
            raise ValueError(f"can't find attack_id. {external_references}")

        return attack_id


    def _pickup_technique_mitre_and_stix_ids(self, all_techniques):
        mitre_and_stix_ids = {}

        for technique in all_techniques:
            stix_id = technique.id
            external_references = technique.external_references
            attack_id = self._get_attack_id(external_references)
            mitre_and_stix_ids[attack_id] = stix_id

        return mitre_and_stix_ids

    def _all_techniques(self, domain):
        mitre_attack_data = self._mitre_attack_data_container.get(domain)
        return mitre_attack_data.get_techniques(remove_revoked_deprecated=True)

    @staticmethod
    def _layer_domain(layer):
        return layer.layer.domain

    @staticmethod
    def _pickup_colored_ids(layer):
        techniques = layer.layer.techniques
        return {technique.techniqueID for technique in techniques if technique.color}

    @staticmethod
    def _load_layer(json_file):
        try:
            with open(json_file, "r", encoding="utf-8") as f:
                dict_ = json.load(f)

        except UnicodeDecodeError as e:
            with open(json_file, "r", encoding="utf-16") as f:
                dict_ = json.load(f)

        layer = Layer()
        layer.from_dict(dict_)
        return layer

if __name__ == "__main__":
    project_root = Path(__file__).parent
    enterprise = project_root / "cti" / "enterprise-attack" / "enterprise-attack.json"
    mobile = project_root / "cti" / "mobile-attack" / "mobile-attack.json"

    mitre_attack_data_container = {
        "enterprise-attack": MitreAttackData(str(enterprise)),
        "mobile-attack": MitreAttackData(str(mobile))
    }
    json_file = Path(__file__).parent / "examples" / "l3-ent.json"
    output_file_path = "~/work/output/not_colored.csv"

    layer_parser = LayerParser(json_file, mitre_attack_data_container)
    layer_parser.pickup_techniques_with_no_colored(output_file_path)
