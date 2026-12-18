# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

import json

from lib4sbom.data.package import SBOMPackage
from lib4sbom.data.relationship import SBOMRelationship
from lib4sbom.license import LicenseScanner

from distro2sbom.distrobuilder.distrobuilder import DistroBuilder


class BrewBuilder(DistroBuilder):
    def __init__(self, name, release, debug=False):
        super().__init__(debug, ecosystem="brew")
        self.sbom_package = SBOMPackage()
        self.sbom_relationship = SBOMRelationship()
        self.license = LicenseScanner()
        self.distro_packages = []
        system_data = self.run_program("sw_vers")
        self.system_data = {}
        for data in system_data:
            if data.startswith("ProductName:"):
                self.system_data["name"]=data.split(':')[1].strip()
            elif data.startswith("ProductVersion:"):
                self.system_data["release"]=data.split(':')[1].strip()
        if name is None and release is None:
            self.name = self.system_data.get("name","UNKNOWN").replace(" ", "-")
            self.release = self.system_data.get("release","UNKNOWN")
        else:
            self.name = name.replace(" ", "-")
            self.release = release
        self.parent = f"Distro-{self.name}"
        # self.root = root
        self.dependencies = {}

    def parse_data(self, filename):
        # Process file containing installed applications
        with open(filename) as dir_file:
            file_data = json.load(dir_file)
        if len(file_data) > 0:
            # Something to process
            distro_root = self.name.lower().replace("_", "-")
            self.sbom_package.initialise()
            self.sbom_package.set_name(distro_root)
            self.sbom_package.set_version(self.release)
            self.sbom_package.set_type("operating-system")
            self.sbom_package.set_supplier("Organisation", "Apple")
            self.sbom_package.set_filesanalysis(False)
            license = "NOASSERTION"
            self.sbom_package.set_licensedeclared(license)
            self.sbom_package.set_licenseconcluded(license)
            # Store package data
            self.sbom_packages[
                (self.sbom_package.get_name(), self.sbom_package.get_value("version"))
            ] = self.sbom_package.get_package()
            self.sbom_relationship.initialise()
            self.sbom_relationship.set_relationship(
                self.parent, "DESCRIBES", distro_root
            )
            self.sbom_relationships.append(self.sbom_relationship.get_relationship())
            for data in file_data["formulae"]:
                if self.debug:
                    print(data["name"])
                self.process_package(data, distro_root)
            # Now process dependencies
            self._process_dependencies()

    def _process_dependencies(self):
        for package, deps in self.dependencies.items():
            if self.debug:
                print(f"{package} has {deps}")
            for dep in deps:
                self.sbom_relationship.initialise()
                self.sbom_relationship.set_relationship(package, "DEPENDS_ON", dep)
                self.sbom_relationships.append(
                    self.sbom_relationship.get_relationship()
                )

    def brew_command(self, command_string):
        command = "brew"
        return self.run_program(f"{command} {command_string}", lines=False)

    def _get_package(self, module_name, parent):
        installed_packages = self.brew_command(f"info --json=v2 {module_name}")
        out = json.loads(installed_packages)
        for package in out.get("formulae", []):
            if self.debug:
                print(f'Processing {package["name"]}')
            # Process Formulae
            self.process_package(package, parent)
            self.analyze(parent, self.dependencies[module_name])

    def analyze(self, parent, dependencies):
        if len(dependencies) == 0:
            return
        else:
            for dependency in dependencies:
                self._get_package(dependency, parent)

    def process_distro_package(self, module_name):
        self.parent = f"{self.name}-{self.release}-Package-{module_name}"
        # Add relationship
        self.sbom_relationship.initialise()
        self.sbom_relationship.set_relationship(
            self.parent, "DESCRIBES", module_name
        )
        self.sbom_relationships.append(self.sbom_relationship.get_relationship())
        self._get_package(module_name, self.parent)
        self._process_dependencies()

    def process_package(self, package, parent="-"):
        self.set_namespace(self.system_data.get("id"))
        package_name = package["name"]
        if self.debug:
            print(f"Process package {package_name}. Parent {parent}")
        # Check if we have already processed this package
        if package_name in self.distro_packages:
            self.sbom_relationship.initialise()
            self.sbom_relationship.set_relationship(
                parent.lower(), "DEPENDS_ON", package_name.lower().replace("_", "-")
            )
            self.sbom_relationships.append(self.sbom_relationship.get_relationship())
            return 0
        self.distro_packages.append(package_name)
        self.sbom_package.initialise()
        installed_versions = package.get("installed", [])
        version = (
            installed_versions[0].get("version", "unknown")
            if installed_versions
            else "unknown"
        )
        sbom = installed_versions[0].get("sbom") if installed_versions else None
        self.sbom_package.set_name(package_name)
        self.sbom_package.set_version(version)
        if parent == "-":
            self.sbom_package.set_type("application")
        self.sbom_package.set_filesanalysis(False)
        installation_file = package.get("urls", [])
        if installation_file is not None:
            if "url" in installation_file["stable"]:
                self.sbom_package.set_downloadlocation(
                    installation_file["stable"]["url"]
                )
            if "checksum" in installation_file["stable"]:
                checksum = installation_file["stable"]["checksum"]
                if checksum is not None:
                    self.sbom_package.set_checksum("SHA256", checksum)
        license_text = package.get("license")
        package_license = self.license.find_license(license_text)
        self.sbom_package.set_licensedeclared(package_license)
        self.sbom_package.set_licenseconcluded(package_license)
        if package_license != "NOASSERTION":
            license_comment = (
                "This information was automatically extracted from the package."
            )
            if license_text != "NOASSERTION" and package_license != license_text:
                self.sbom_package.set_licensedeclared("NOASSERTION")
                license_comment = f"{license_comment} {self.sbom_package.get_name()} declares {license_text} which is not currently a valid SPDX License identifier or expression."
            if self.license.deprecated(package_license):
                license_comment = (
                    f"{license_comment} {package_license} is now deprecated."
                )
            self.sbom_package.set_licensecomments(license_comment)
        self.sbom_package.set_supplier("UNKNOWN", "NOASSERTION")
        if package.get("desc") != "":
            self.sbom_package.set_summary(package.get("desc"))
        if package.get("homepage") != "":
            self.sbom_package.set_homepage(package.get("homepage"))
        self.sbom_package.set_purl(self.get_purl(package_name, version, ""))
        if sbom is not None:
            self.sbom_package.set_externalreference("OTHER", "bom", sbom)
        # Supplier or Distributor
        if package.get("tap") != "":
            self.sbom_package.set_supplier(
                "organization", package.get("tap").split("/")[0].capitalize()
            )
        # Dependencies?
        dependencies = installed_versions[0].get("runtime_dependencies") if installed_versions else None
        if dependencies is not None:
            deps = []
            for dep in dependencies:
                deps.append(dep["full_name"])
            self.dependencies[package_name] = deps
        # Store package data
        self.sbom_packages[
            (self.sbom_package.get_name(), self.sbom_package.get_value("version"))
        ] = self.sbom_package.get_package()
        # Add relationship
        self.sbom_relationship.initialise()
        if parent != "-":
            self.sbom_relationship.set_relationship(
                parent.lower(), "DEPENDS_ON", package_name
            )
        else:
            self.sbom_relationship.set_relationship(
                self.parent, "DESCRIBES", package_name
            )
        self.sbom_relationships.append(self.sbom_relationship.get_relationship())
        return 1

    def process_system(self):
        distro_root = self.name.lower().replace("_", "-")
        self.sbom_package.initialise()
        self.sbom_package.set_name(distro_root)
        self.sbom_package.set_version(self.release)
        self.sbom_package.set_type("operating-system")
        self.sbom_package.set_supplier("Organisation", "Apple")
        self.sbom_package.set_filesanalysis(False)
        license = "NOASSERTION"
        self.sbom_package.set_licensedeclared(license)
        self.sbom_package.set_licenseconcluded(license)
        # Store package data
        self.sbom_packages[
            (self.sbom_package.get_name(), self.sbom_package.get_value("version"))
        ] = self.sbom_package.get_package()
        self.sbom_relationship.initialise()
        self.sbom_relationship.set_relationship(self.parent, "DESCRIBES", distro_root)
        self.sbom_relationships.append(self.sbom_relationship.get_relationship())
        # Get installed packages
        installed_packages = self.brew_command("info --json=v2 --installed")
        out = json.loads(installed_packages)
        for package in out.get("formulae", []):
            if self.debug:
                print(f'Processing {package["name"]}')
            # Process Formulae
            self.process_package(package, distro_root)
        # Now process dependencies
        self._process_dependencies()
