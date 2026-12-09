from dataclasses import dataclass, field


@dataclass
class PolicySetting:
    """One individual policy setting extracted from a GPO report."""

    parent_policy_name: str = ""
    policy_configuration: str = ""
    policy_name: str = ""
    state: str = ""
    scope: str = ""
    gpo_status: str = ""

    values: list[str] = field(default_factory=list)

    comment: str = ""
    description: str = ""
    supported_on: str = ""

    @property
    def gpo_relevant_configuration(self) -> str:
        """Compatibility property used by the parser's console output."""
        return self.policy_name


@dataclass
class GpoLink:
    """A location where the GPO is linked."""

    location: str = ""
    enforced: str = ""
    link_status: str = ""
    path: str = ""


@dataclass
class GpoDelegation:
    """A permission entry from the GPO Delegation section."""

    name: str = ""
    allowed_permissions: str = ""
    inherited: str = ""


@dataclass
class GpoReport:
    """Complete structured information extracted from one GPMC HTML report."""

    gpo_name: str = ""
    source_file: str = ""
    data_collected_on: str = ""

    # General information such as Domain, Owner, Created, Modified, etc.
    details: dict[str, str] = field(default_factory=dict)

    # GPO links
    links: list[GpoLink] = field(default_factory=list)
    link_scope_note: str = ""

    # Security filtering
    security_filtering: list[str] = field(default_factory=list)

    # Delegation permissions
    delegation: list[GpoDelegation] = field(default_factory=list)

    # Configuration section statuses
    computer_configuration_status: str = ""
    user_configuration_status: str = ""

    # Central store / ADMX information
    policy_definitions_source: str = ""

    # Individual policy settings
    policies: list[PolicySetting] = field(default_factory=list)

    # Scopes with no configured policies
    empty_scopes: list[str] = field(default_factory=list)

    # Tables or sections that the parser has not yet understood
    unparsed_sections: list[str] = field(default_factory=list)

    @property
    def gpo_status(self) -> str:
        return self.details.get("GPO Status", "")