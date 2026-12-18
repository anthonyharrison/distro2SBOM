# Copyright (C) 2023 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import os
import re
import subprocess
import unicodedata
from pathlib import Path
from lib4sbom.utils import format_supplier


class DistroBuilder:
    def __init__(self, debug=False, ecosystem="generic"):
        self.sbom_packages = {}
        self.sbom_relationships = []
        self.debug = debug
        self.root = os.environ.get("DISTRO2SBOM_ROOT_PATH", "")
        self.namespace = None
        self.ecosystem = ecosystem

    def get_data(self):
        pass

    def parse_data(self):
        pass

    def process_system(self):
        print("[ERROR] Feature not available")

    def run_program(self, command_line, lines=True):
        # Remove any null bytes
        command_line = command_line.replace("\x00", "")
        # Split command line into individual elements
        params = command_line.split()
        res = subprocess.run(params, capture_output=True, text=True)
        return res.stdout.splitlines() if lines else res.stdout

    def format_cpe_component(self, component):
        # CPE formatted strings do not permit whitespace. Hyphen, period and
        # underscore are the only punctuation characters allowed unquoted.
        # RPM metadata can contain backslash-escaped characters; preserve that
        # quoting, except for whitespace where the escape becomes redundant.
        quoted_punctuation = "!\"#$%&'()*+,/:;<=>?@[]^`{|}~"
        formatted = []
        index = 0
        while index < len(component):
            char = component[index]
            if char.isspace():
                formatted.append("_")
                index += 1
            elif char == "\\":
                if index + 1 < len(component) and component[index + 1].isspace():
                    formatted.append("_")
                    index += 2
                elif index + 1 < len(component) and component[index + 1] in quoted_punctuation + "\\":
                    formatted.append("\\" + component[index + 1])
                    index += 2
                elif index + 1 < len(component) and component[index + 1] in "-._":
                    formatted.append(component[index + 1])
                    index += 2
                else:
                    formatted.append("\\\\")
                    index += 1
            elif char.isalnum() or char in "-._":
                formatted.append(char)
                index += 1
            else:
                formatted.append("\\" + char)
                index += 1
        return "".join(formatted)

    # def format_supplier(self, supplier_info, include_email=True):
    #     # See https://stackoverflow.com/questions/1207457/convert-a-unicode-string-to-a-string-in-python-containing-extra-symbols
    #     # And convert byte object to a string
    #     name_str = (
    #         unicodedata.normalize("NFKD", supplier_info)
    #         .encode("ascii", "ignore")
    #         .decode("utf-8")
    #     )
    #     if " " in name_str:
    #         # Get names assumed to be at least two names <first> <surname>
    #         names = re.findall(r"[a-zA-Z\.\]+ [A-Za-z]+ ", name_str)
    #     else:
    #         # Handle case where only single name provided
    #         names = [name_str]
    #     # Get email addresses
    #     # Use RFC-5322 compliant regex (https://regex101.com/library/6EL6YF)
    #     emails = re.findall(
    #         r"((?:[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*|\"(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21\x23-\x5b\x5d-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])*\")@(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?|\[(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?|[a-z0-9-]*[a-z0-9]:(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21-\x5a\x53-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])+)\]))",
    #         supplier_info,
    #         re.IGNORECASE,
    #     )
    #     supplier = " ".join(n for n in names)
    #     if include_email and len(emails) > 0:
    #         # Only one email can be specified, so choose last one
    #         supplier = supplier + "(" + emails[-1] + ")"
    #     return re.sub(" +", " ", supplier.strip())

    # def format_supplier(self, supplier_info, include_email=True):

    #     # See https://stackoverflow.com/questions/1207457/convert-a-unicode-string-to-a-string-in-python-containing-extra-symbols
    #     # And convert byte object to a string
    #     name_str = (
    #         unicodedata.normalize("NFKD", supplier_info)
    #         .encode("ascii", "ignore")
    #         .decode("utf-8")
    #     )
    #     if " " in name_str:
    #         # Get names assumed to be at least two names <first> <surname>
    #         names = re.findall(r"[a-zA-Z\.\]+ [A-Za-z]+ ", name_str)
    #     else:
    #         # Handle case where only single name provided
    #         names = [name_str]
    #     # Get email addresses
    #     # Use RFC-5322 compliant regex (https://regex101.com/library/6EL6YF)
    #     emails = re.findall(
    #         r"((?:[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*|\"(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21\x23-\x5b\x5d-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])*\")@(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?|\[(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?|[a-z0-9-]*[a-z0-9]:(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x21-\x5a\x53-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])+)\]))",
    #         supplier_info,
    #         re.IGNORECASE,
    #     )
    #     supplier = " ".join(n for n in names)
    #     if include_email and len(emails) > 0:
    #         # Only one email can be specified, so choose last one
    #         supplier = supplier + "(" + emails[-1] + ")"
    #     return re.sub(" +", " ", supplier.strip())

    def get_packages(self):
        return self.sbom_packages

    def get_relationships(self):
        if self.debug:
            print(self.sbom_relationships)
        return self.sbom_relationships

    def get_parent(self):
        return self.parent

    def get_system(self):
        # Extract metadata from file
        OS_FILE = f"{self.root}/etc/os-release"
        metadata = {}
        filePath = Path(OS_FILE)
        # Check path exists and is a valid file
        if filePath.exists() and filePath.is_file():
            os_file = open(OS_FILE)
            lines = os_file.readlines()
            for line in lines:
                if len(line.strip()) > 0 and "=" in line:
                    data = line.split("=")
                    metadata[data[0].lower()] = data[1].replace('"', "").strip()
        return metadata

    def set_namespace(self, namespace):
        if namespace != "":
            self.namespace = namespace

    def get_namespace(self):
        if self.namespace is not None:
            return f"{self.namespace}/"
        return ""

    def get_purl(self, package, version, architecture, distro=None):
        arch_component = architecture
        if len(arch_component) > 0:
            arch_component = f"?arch={arch_component}"
            if distro is not None:
                arch_component = f"{arch_component}&distro={distro}"
        elif distro is not None:
            arch_component = f"?distro={distro}"
        return f"pkg:{self.ecosystem}/{self.get_namespace()}{package}@{version}{arch_component}"
