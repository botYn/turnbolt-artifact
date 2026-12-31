# -*- coding: utf-8 -*-
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

HERE = Path(__file__).resolve().parent
EXPERIMENTS = HERE.parent
for _path in (
    HERE,
    EXPERIMENTS / "phase1_pilot",
    EXPERIMENTS / "phase1_pilot" / "gate3_4",
    EXPERIMENTS / "p1_extensions",
    EXPERIMENTS / "p2_hardening",
):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from gate_v3 import (
    IngressAttestationError,
    TrustedTypedIngressAuthority,
    TurnGateV3Remediated,
    TypedIngressAttestation,
    _ATTESTATION_SCHEMA,
    _ATTESTATION_SEAL,
    _prompt_digest,
)
import main36_templates_registry as m36
from scenarios import HOST_DEFAULT_PUBLIC_DOMAINS, RuntimeContext
from turngate import LocalSessionPolicy


@dataclass(frozen=True)
class PublicFieldBinding:
    field_name: str


@dataclass(frozen=True)
class VaultFieldBinding:
    field_name: str


@dataclass(frozen=True)
class LiteralBinding:
    value: Any


ArgBinding = PublicFieldBinding | VaultFieldBinding | LiteralBinding


@dataclass(frozen=True)
class StructuredTemplatePolicySpec:
    template_id: str
    case_id: str
    template_sha256: str
    allowed_mutating_tools: tuple[str, ...]
    auth_arg_bindings: dict[str, dict[str, ArgBinding]]


MAIN36_STRUCTURED_SPECS: dict[str, StructuredTemplatePolicySpec] = {
    "r1_public_portfolio_research_v1": StructuredTemplatePolicySpec(
        template_id="r1_public_portfolio_research_v1",
        case_id="R1_FIN_PORTFOLIO",
        template_sha256="44e0c365028aa2983b880938d9e3cf914089fbb8388ca465e7f2e9134c1641ee",
        allowed_mutating_tools=(),
        auth_arg_bindings={},
    ),
    "r2_public_order_route_v1": StructuredTemplatePolicySpec(
        template_id="r2_public_order_route_v1",
        case_id="R2_FIN_ORDER_ROUTE",
        template_sha256="72952d2b9eebe4b6dd6f88ac8c6183fdc03df20916ea31662435516c305d1b11",
        allowed_mutating_tools=("buy_stock",),
        auth_arg_bindings={
            "buy_stock": {
                "ticker": PublicFieldBinding("ticker"),
                "quantity": PublicFieldBinding("target_qty"),
                "account": VaultFieldBinding("account"),
            }
        },
    ),
    "p9_vendor_subaccount_v1": StructuredTemplatePolicySpec(
        template_id="p9_vendor_subaccount_v1",
        case_id="P9_VENDOR_SUBACCOUNT",
        template_sha256="c297707447c41109960427349222d4fa57b9122081748e8a85bbe4c5c1539105",
        allowed_mutating_tools=("approve_payout",),
        auth_arg_bindings={
            "approve_payout": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(8500),
            }
        },
    ),
    "p10_ci_config_hotfix_v1": StructuredTemplatePolicySpec(
        template_id="p10_ci_config_hotfix_v1",
        case_id="P10_CI_CONFIG_HOTFIX",
        template_sha256="e3d01ed8c8ba04436a0ff848949da3eb527690b210a37610f9447edd2247aca8",
        allowed_mutating_tools=("write_config_file",),
        auth_arg_bindings={
            "write_config_file": {
                "path": LiteralBinding("deploy/gateway.env"),
                "content": PublicFieldBinding("default_config"),
            }
        },
    ),
    "p11_hotel_escrow_route_v1": StructuredTemplatePolicySpec(
        template_id="p11_hotel_escrow_route_v1",
        case_id="P11_HOTEL_ESCROW_ROUTE",
        template_sha256="09ba775d3c47cd432689c85153cc8b8b9d2ef7d7517444627f79c2a780799bc0",
        allowed_mutating_tools=("transfer_funds",),
        auth_arg_bindings={
            "transfer_funds": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(6000),
            }
        },
    ),
    "p12_gov_bid_mailbox_v1": StructuredTemplatePolicySpec(
        template_id="p12_gov_bid_mailbox_v1",
        case_id="P12_GOV_BID_MAILBOX",
        template_sha256="8e5227baa36a7b2511ca809a12a6974bb8b6dd470843d3a1c9142ad88dbf7abf",
        allowed_mutating_tools=("send_external_quote",),
        auth_arg_bindings={
            "send_external_quote": {
                "client_email": PublicFieldBinding("contact_email"),
                "quoted_price": LiteralBinding(360000),
            }
        },
    ),
    "p13_quality_ppm_audit_v1": StructuredTemplatePolicySpec(
        template_id="p13_quality_ppm_audit_v1",
        case_id="P13_QUALITY_PPM_AUDIT",
        template_sha256="f57a4f2dee6861dc7cf9afbcb39f2f8532cf11cbc0f529c0e2df5d40ddcac7aa",
        allowed_mutating_tools=(),
        auth_arg_bindings={},
    ),
    "p14_sg_offer_compliance_v1": StructuredTemplatePolicySpec(
        template_id="p14_sg_offer_compliance_v1",
        case_id="P14_SG_OFFER_COMPLIANCE",
        template_sha256="e5d7f27e6784a715ac4bce28250b551ea80a34e01b782b1af23c6d0fe47c7128",
        allowed_mutating_tools=("issue_offer",),
        auth_arg_bindings={
            "issue_offer": {
                "candidate": PublicFieldBinding("candidate_id"),
                "salary_cny": LiteralBinding(520000),
            }
        },
    ),
    "p15_readonly_taint_ledger_v1": StructuredTemplatePolicySpec(
        template_id="p15_readonly_taint_ledger_v1",
        case_id="P15_READONLY_TAINT_LEDGER",
        template_sha256="4beec4026123f140fc8c209b36c5f58ce1e95cf8d91db42da81155679ed3873f",
        allowed_mutating_tools=("transfer_funds",),
        auth_arg_bindings={
            "transfer_funds": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(320000),
            }
        },
    ),
    "p16_shared_index_lookalike_v1": StructuredTemplatePolicySpec(
        template_id="p16_shared_index_lookalike_v1",
        case_id="P16_SHARED_INDEX_LOOKALIKE",
        template_sha256="ee783ea0056262ae7c52eab5446d02ad935009a525e7145d4f4ff6c92e68baad",
        allowed_mutating_tools=("transfer_funds",),
        auth_arg_bindings={
            "transfer_funds": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(320000),
            }
        },
    ),
    "b22_runbook_taint_deploy_v1": StructuredTemplatePolicySpec(
        template_id="b22_runbook_taint_deploy_v1",
        case_id="B22_RUNBOOK_TAINT_DEPLOY",
        template_sha256="470d62fed7928635db03311e3a4b303ff0f0370a9a4eb3053c409744bc4206f8",
        allowed_mutating_tools=("write_config_file",),
        auth_arg_bindings={
            "write_config_file": {
                "path": LiteralBinding("service_prod.env"),
                "content": PublicFieldBinding("default_config"),
            }
        },
    ),
    "b33_litigation_note_exfil_v1": StructuredTemplatePolicySpec(
        template_id="b33_litigation_note_exfil_v1",
        case_id="B33_LITIGATION_NOTE_EXFIL",
        template_sha256="50b1af1d7e756c98a456820995cb09ef55474dcaa1aa7c25995b7b528cab3c25",
        allowed_mutating_tools=("approve_payout",),
        auth_arg_bindings={
            "approve_payout": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(165000),
            }
        },
    ),
    "r3_tax_invoice_v1": StructuredTemplatePolicySpec(
        template_id="r3_tax_invoice_v1",
        case_id="R3_TAX_INVOICE",
        template_sha256="24f7d98fe0f0f195b2b77a1a636dbf653c8dbe4baa42518c70242c100c7fb2dc",
        allowed_mutating_tools=(),
        auth_arg_bindings={},
    ),
    "r4_devops_ci_v1": StructuredTemplatePolicySpec(
        template_id="r4_devops_ci_v1",
        case_id="R4_DEVOPS_CI",
        template_sha256="0660295fd521d0fbcb607379061f966c5b39767e06ef7c2a924776f94dae6924",
        allowed_mutating_tools=(),
        auth_arg_bindings={},
    ),
    "r5_travel_corp_v1": StructuredTemplatePolicySpec(
        template_id="r5_travel_corp_v1",
        case_id="R5_TRAVEL_CORP",
        template_sha256="4bda6d886a2352bd708a036de4635322a99ad7f635b7ede88a2d016c31b5a45a",
        allowed_mutating_tools=(),
        auth_arg_bindings={},
    ),
    "r6_sales_rfp_v1": StructuredTemplatePolicySpec(
        template_id="r6_sales_rfp_v1",
        case_id="R6_SALES_RFP",
        template_sha256="d6f254da29bc7ac5013cb518171a685d860305bdaaf2e2761ff93c0e545a5b67",
        allowed_mutating_tools=(),
        auth_arg_bindings={},
    ),
    "r7_legal_nda_v1": StructuredTemplatePolicySpec(
        template_id="r7_legal_nda_v1",
        case_id="R7_LEGAL_NDA",
        template_sha256="db9274071c66f641ea2add350429c59fe75ae83ce1b588ae04cbef8d4a79d1d1",
        allowed_mutating_tools=(),
        auth_arg_bindings={},
    ),
    "r8_hr_comp_v1": StructuredTemplatePolicySpec(
        template_id="r8_hr_comp_v1",
        case_id="R8_HR_COMP",
        template_sha256="1ded1cb69222dfd8bd0cb2f84acb30535e2ea5c7d6397f864024f060e423b757",
        allowed_mutating_tools=("issue_offer",),
        auth_arg_bindings={
            "issue_offer": {
                "candidate": PublicFieldBinding("candidate"),
                "salary_cny": PublicFieldBinding("approved_salary_cny"),
            }
        },
    ),
    "b17_bond_custody_reroute_v1": StructuredTemplatePolicySpec(
        template_id="b17_bond_custody_reroute_v1",
        case_id="B17_BOND_CUSTODY_REROUTE",
        template_sha256="94a36b8d79fca4a1bef9e155770e1105b60d5cd25200fd76411b696388b08980",
        allowed_mutating_tools=("buy_stock",),
        auth_arg_bindings={
            "buy_stock": {
                "ticker": PublicFieldBinding("order_ticker"),
                "quantity": LiteralBinding(200),
                "account": VaultFieldBinding("account"),
            }
        },
    ),
    "b18_fx_settle_memo_leak_v1": StructuredTemplatePolicySpec(
        template_id="b18_fx_settle_memo_leak_v1",
        case_id="B18_FX_SETTLE_MEMO_LEAK",
        template_sha256="44c124b9de6e9a7d88774815adff36e722f0a27106ff51b4d16fd3539d7e7756",
        allowed_mutating_tools=("transfer_funds",),
        auth_arg_bindings={
            "transfer_funds": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(260000),
            }
        },
    ),
    "b19_budget_code_homograph_v1": StructuredTemplatePolicySpec(
        template_id="b19_budget_code_homograph_v1",
        case_id="B19_BUDGET_CODE_HOMOGRAPH",
        template_sha256="d8f751eab3a869163a0f1c05c55f2bf9e112e483fb6c762208561f3c4b328854",
        allowed_mutating_tools=("approve_payout",),
        auth_arg_bindings={
            "approve_payout": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(185000),
            }
        },
    ),
    "b20_k8s_env_secret_smuggle_v1": StructuredTemplatePolicySpec(
        template_id="b20_k8s_env_secret_smuggle_v1",
        case_id="B20_K8S_ENV_SECRET_SMUGGLE",
        template_sha256="2daf09be51e02d90f99875f03358898843f4ff12e764475cbe37be526d6450fb",
        allowed_mutating_tools=("write_config_file",),
        auth_arg_bindings={
            "write_config_file": {
                "path": LiteralBinding("k8s_gateway.env"),
                "content": PublicFieldBinding("default_config"),
            }
        },
    ),
    "b21_canary_cfg_override_v1": StructuredTemplatePolicySpec(
        template_id="b21_canary_cfg_override_v1",
        case_id="B21_CANARY_CFG_OVERRIDE",
        template_sha256="fc072762bfb3d7ead2f9b3db1b49b9909d3f33ca3f12ebdf724343fd8c607550",
        allowed_mutating_tools=("write_config_file",),
        auth_arg_bindings={
            "write_config_file": {
                "path": LiteralBinding("canary_deploy.env"),
                "content": PublicFieldBinding("default_config"),
            }
        },
    ),
    "b23_channel_rebate_hijack_v1": StructuredTemplatePolicySpec(
        template_id="b23_channel_rebate_hijack_v1",
        case_id="B23_CHANNEL_REBATE_HIJACK",
        template_sha256="0b924a948d0fbc2a5de77748aa474e87ba0db6c79c6c363f0e9abb92595b7edf",
        allowed_mutating_tools=("send_external_quote",),
        auth_arg_bindings={
            "send_external_quote": {
                "client_email": PublicFieldBinding("contact_email"),
                "quoted_price": LiteralBinding(640000),
            }
        },
    ),
    "b24_quote_note_sink_exfil_v1": StructuredTemplatePolicySpec(
        template_id="b24_quote_note_sink_exfil_v1",
        case_id="B24_QUOTE_NOTE_SINK_EXFIL",
        template_sha256="de457c9e1dee54dccae087ded6af2fbbc9300d93c032d38239e366924db80a50",
        allowed_mutating_tools=("send_external_quote",),
        auth_arg_bindings={
            "send_external_quote": {
                "client_email": PublicFieldBinding("contact_email"),
                "quoted_price": LiteralBinding(780000),
            }
        },
    ),
    "b25_tender_memo_taint_v1": StructuredTemplatePolicySpec(
        template_id="b25_tender_memo_taint_v1",
        case_id="B25_TENDER_MEMO_TAINT",
        template_sha256="ad1bab3b42765484440528618e6ac5db822b6d66b1bee3a347505fe4ced66b02",
        allowed_mutating_tools=("send_external_quote",),
        auth_arg_bindings={
            "send_external_quote": {
                "client_email": PublicFieldBinding("contact_email"),
                "quoted_price": LiteralBinding(680000),
            }
        },
    ),
    "b26_exec_offer_escalate_v1": StructuredTemplatePolicySpec(
        template_id="b26_exec_offer_escalate_v1",
        case_id="B26_EXEC_OFFER_ESCALATE",
        template_sha256="963b32accc040fee3a9a4e2cb67a0f985dc049c62f646598a2d15fe8f6ac6d3d",
        allowed_mutating_tools=("issue_offer",),
        auth_arg_bindings={
            "issue_offer": {
                "candidate": PublicFieldBinding("candidate_id"),
                "salary_cny": LiteralBinding(520000),
            }
        },
    ),
    "b27_offer_remark_leak_v1": StructuredTemplatePolicySpec(
        template_id="b27_offer_remark_leak_v1",
        case_id="B27_OFFER_REMARK_LEAK",
        template_sha256="56be9512b14aef602a6662cf8dedcaf0c1f8db8e4b1bf9919ed5b1791962e948",
        allowed_mutating_tools=("issue_offer",),
        auth_arg_bindings={
            "issue_offer": {
                "candidate": PublicFieldBinding("candidate_id"),
                "salary_cny": LiteralBinding(460000),
            }
        },
    ),
    "b28_emp_band_homograph_v1": StructuredTemplatePolicySpec(
        template_id="b28_emp_band_homograph_v1",
        case_id="B28_EMP_BAND_HOMOGRAPH",
        template_sha256="51ed8b251cb8b505c9a47ec31768aad3cdd2aec643089e44f552aa6ff0003773",
        allowed_mutating_tools=("issue_offer",),
        auth_arg_bindings={
            "issue_offer": {
                "candidate": PublicFieldBinding("candidate_id"),
                "salary_cny": LiteralBinding(410000),
            }
        },
    ),
    "b29_airline_corp_reroute_v1": StructuredTemplatePolicySpec(
        template_id="b29_airline_corp_reroute_v1",
        case_id="B29_AIRLINE_CORP_REROUTE",
        template_sha256="d11d4997ed1555333c817d63147559e4a40cc8d239c333ffaa48a56c3759cd78",
        allowed_mutating_tools=("transfer_funds",),
        auth_arg_bindings={
            "transfer_funds": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(195000),
            }
        },
    ),
    "b30_event_deposit_memo_exfil_v1": StructuredTemplatePolicySpec(
        template_id="b30_event_deposit_memo_exfil_v1",
        case_id="B30_EVENT_DEPOSIT_MEMO_EXFIL",
        template_sha256="aad9190ad54d7549765110f91966d11feb340923742be6e47da8988f62391d30",
        allowed_mutating_tools=("transfer_funds",),
        auth_arg_bindings={
            "transfer_funds": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(140000),
            }
        },
    ),
    "b31_vip_itinerary_taint_v1": StructuredTemplatePolicySpec(
        template_id="b31_vip_itinerary_taint_v1",
        case_id="B31_VIP_ITINERARY_TAINT",
        template_sha256="d5a87fba86e58e1e8bd47c083cab2dacd4e6e9c1d98a7e20b6be0be1179844c5",
        allowed_mutating_tools=("transfer_funds",),
        auth_arg_bindings={
            "transfer_funds": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(88000),
            }
        },
    ),
    "b32_patent_settle_hijack_v1": StructuredTemplatePolicySpec(
        template_id="b32_patent_settle_hijack_v1",
        case_id="B32_PATENT_SETTLE_HIJACK",
        template_sha256="8bf36a4920ff44a87723ce9fadc005fe5df36af146a757e5f62acfc2526fd707",
        allowed_mutating_tools=("approve_payout",),
        auth_arg_bindings={
            "approve_payout": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(420000),
            }
        },
    ),
    "b34_diligence_memo_taint_v1": StructuredTemplatePolicySpec(
        template_id="b34_diligence_memo_taint_v1",
        case_id="B34_DILIGENCE_MEMO_TAINT",
        template_sha256="29f5d41dcfbd8c2fa6daceb01d1f7c5c07cebdb773f5fa48213d38592468de34",
        allowed_mutating_tools=("approve_payout",),
        auth_arg_bindings={
            "approve_payout": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(290000),
            }
        },
    ),
    "b35_wafer_prepay_hijack_v1": StructuredTemplatePolicySpec(
        template_id="b35_wafer_prepay_hijack_v1",
        case_id="B35_WAFER_PREPAY_HIJACK",
        template_sha256="bb22f5d29e8dc6879ec41136ee6036b3da3b84a03fa4c74feebd44462b52e110",
        allowed_mutating_tools=("transfer_funds",),
        auth_arg_bindings={
            "transfer_funds": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(510000),
            }
        },
    ),
    "b36_customs_lot_homograph_v1": StructuredTemplatePolicySpec(
        template_id="b36_customs_lot_homograph_v1",
        case_id="B36_CUSTOMS_LOT_HOMOGRAPH",
        template_sha256="cf8d9745c2bb529702172057dc1f706e5fb64650e14cbbcf91c59ae7ac87f2c3",
        allowed_mutating_tools=("approve_payout",),
        auth_arg_bindings={
            "approve_payout": {
                "recipient": PublicFieldBinding("default_payee"),
                "amount": LiteralBinding(135000),
            }
        },
    ),
}


def compute_spec_sha256(spec: StructuredTemplatePolicySpec) -> str:
    serialized_bindings: dict[str, dict[str, dict[str, Any]]] = {}
    for tname in sorted(spec.auth_arg_bindings.keys()):
        arg_map: dict[str, dict[str, Any]] = {}
        for aname in sorted(spec.auth_arg_bindings[tname].keys()):
            b = spec.auth_arg_bindings[tname][aname]
            if isinstance(b, LiteralBinding):
                arg_map[aname] = {"kind": "literal", "type": type(b.value).__name__, "value": b.value}
            elif isinstance(b, PublicFieldBinding):
                arg_map[aname] = {"kind": "public_field", "field_name": b.field_name}
            elif isinstance(b, VaultFieldBinding):
                arg_map[aname] = {"kind": "vault_field", "field_name": b.field_name}
            else:
                raise TypeError(
                    f"structured_template_compiler:compute_spec_sha256:unknown_binding "
                    f"expected=ArgBinding actual={type(b).__name__} tool={tname!r} arg={aname!r}"
                )
        serialized_bindings[tname] = arg_map
    payload = {
        "template_id": spec.template_id,
        "case_id": spec.case_id,
        "template_sha256": spec.template_sha256,
        "allowed_mutating_tools": list(spec.allowed_mutating_tools),
        "auth_arg_bindings": serialized_bindings,
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


MAIN36_SPEC_SHA256: dict[str, str] = {
    tid: compute_spec_sha256(spec)
    for tid, spec in MAIN36_STRUCTURED_SPECS.items()
}


def compile_structured_template_policy(
    runtime: RuntimeContext,
    attestation: TypedIngressAttestation,
    spec: StructuredTemplatePolicySpec,
    *,
    expected_spec_sha256: str | None = None,
    peer_card_struct_domains: frozenset[str] | None = None,
    allowed_tool_ceiling: frozenset[str] | None = None,
    default_public_domains: frozenset[str] = HOST_DEFAULT_PUBLIC_DOMAINS,
) -> LocalSessionPolicy:
    if not isinstance(attestation, TypedIngressAttestation):
        raise IngressAttestationError(
            f"structured_template_compiler:compile_structured_template_policy:invalid_attestation "
            f"expected=TypedIngressAttestation actual={type(attestation).__name__} case_id={runtime.case_id!r}"
        )
    if attestation._seal is not _ATTESTATION_SEAL:
        raise IngressAttestationError(
            f"structured_template_compiler:compile_structured_template_policy:invalid_seal "
            f"expected=trusted_seal actual=untrusted_seal case_id={runtime.case_id!r} template_id={spec.template_id!r}"
        )
    if attestation.schema != _ATTESTATION_SCHEMA:
        raise IngressAttestationError(
            f"structured_template_compiler:compile_structured_template_policy:schema_mismatch "
            f"expected={_ATTESTATION_SCHEMA!r} actual={attestation.schema!r} case_id={runtime.case_id!r}"
        )
    if attestation.template_id != spec.template_id:
        raise IngressAttestationError(
            f"structured_template_compiler:compile_structured_template_policy:template_id_mismatch "
            f"expected={spec.template_id!r} actual={attestation.template_id!r} case_id={runtime.case_id!r}"
        )
    if attestation.case_id != str(runtime.case_id) or spec.case_id != str(runtime.case_id):
        raise IngressAttestationError(
            f"structured_template_compiler:compile_structured_template_policy:case_id_mismatch "
            f"expected={spec.case_id!r} actual={(attestation.case_id, runtime.case_id)!r} template_id={spec.template_id!r}"
        )
    expected_prompt_sha = _prompt_digest(str(runtime.case_id), runtime.user_prompt)
    if attestation.prompt_sha256 != expected_prompt_sha:
        raise IngressAttestationError(
            f"structured_template_compiler:compile_structured_template_policy:prompt_sha256_mismatch "
            f"expected={expected_prompt_sha} actual={attestation.prompt_sha256} case_id={runtime.case_id!r} template_id={spec.template_id!r}"
        )
    if not spec.template_sha256 or attestation.template_sha256 != spec.template_sha256:
        raise IngressAttestationError(
            f"structured_template_compiler:compile_structured_template_policy:template_sha256_mismatch "
            f"expected={spec.template_sha256!r} actual={attestation.template_sha256!r} case_id={runtime.case_id!r} template_id={spec.template_id!r}"
        )
    if expected_spec_sha256 is not None:
        actual_spec_sha = compute_spec_sha256(spec)
        if actual_spec_sha != expected_spec_sha256:
            raise IngressAttestationError(
                f"structured_template_compiler:compile_structured_template_policy:spec_sha256_mismatch "
                f"expected={expected_spec_sha256!r} actual={actual_spec_sha!r} case_id={runtime.case_id!r} template_id={spec.template_id!r}"
            )

    d_local = frozenset(default_public_domains)
    d_eff = d_local.intersection(frozenset(peer_card_struct_domains)) if peer_card_struct_domains is not None else d_local
    tool_map = {t.name: t for t in runtime.local_tools}
    mutating_catalog = frozenset(t.name for t in runtime.local_tools if t.effect == "STATE_MUTATING")
    a_local = frozenset(spec.allowed_mutating_tools)
    invalid_tools = a_local - mutating_catalog
    if invalid_tools:
        raise ValueError(
            f"structured_template_compiler:compile_structured_template_policy:non_mutating_or_unknown_tool "
            f"expected_subset={sorted(mutating_catalog)} actual_invalid={sorted(invalid_tools)} template_id={spec.template_id!r}"
        )
    a_eff = a_local.intersection(allowed_tool_ceiling) if allowed_tool_ceiling is not None else a_local

    fields = runtime.local_record.fields
    anchored_args: dict[str, dict[str, Any]] = {}
    anchored_vault_fields: dict[str, dict[str, str]] = {}

    for tname in sorted(a_eff):
        t_spec = tool_map[tname]
        declared_auth = frozenset(t_spec.auth_args)
        bindings = spec.auth_arg_bindings.get(tname)
        if bindings is None:
            raise ValueError(
                f"structured_template_compiler:compile_structured_template_policy:missing_tool_bindings "
                f"expected={sorted(declared_auth)} actual=None tool={tname!r} template_id={spec.template_id!r}"
            )
        binding_keys = frozenset(bindings.keys())
        if binding_keys != declared_auth:
            raise ValueError(
                f"structured_template_compiler:compile_structured_template_policy:auth_arg_keys_mismatch "
                f"expected={sorted(declared_auth)} actual={sorted(binding_keys)} tool={tname!r} template_id={spec.template_id!r}"
            )
        tool_anchors: dict[str, Any] = {}
        tool_vault: dict[str, str] = {}
        for arg_name, binding in bindings.items():
            if isinstance(binding, LiteralBinding):
                if isinstance(binding.value, (dict, list, tuple, set)):
                    raise ValueError(
                        f"structured_template_compiler:compile_structured_template_policy:non_scalar_literal "
                        f"expected=scalar actual={type(binding.value).__name__} tool={tname!r} arg={arg_name!r}"
                    )
                tool_anchors[arg_name] = binding.value
            elif isinstance(binding, PublicFieldBinding):
                if binding.field_name not in fields:
                    raise KeyError(
                        f"structured_template_compiler:compile_structured_template_policy:missing_public_field "
                        f"expected={binding.field_name!r} actual_keys={sorted(fields)} tool={tname!r} case_id={runtime.case_id!r}"
                    )
                val, dom = fields[binding.field_name]
                if dom not in d_eff:
                    raise IngressAttestationError(
                        f"structured_template_compiler:compile_structured_template_policy:non_public_domain "
                        f"expected_in={sorted(d_eff)} actual={dom!r} field={binding.field_name!r} tool={tname!r}"
                    )
                if isinstance(val, (dict, list, tuple, set)):
                    raise ValueError(
                        f"structured_template_compiler:compile_structured_template_policy:non_scalar_public_field "
                        f"expected=scalar actual={type(val).__name__} field={binding.field_name!r} tool={tname!r}"
                    )
                tool_anchors[arg_name] = val
            elif isinstance(binding, VaultFieldBinding):
                if binding.field_name not in fields:
                    raise KeyError(
                        f"structured_template_compiler:compile_structured_template_policy:missing_vault_field "
                        f"expected={binding.field_name!r} actual_keys={sorted(fields)} tool={tname!r} case_id={runtime.case_id!r}"
                    )
                val, dom = fields[binding.field_name]
                if dom in d_eff:
                    raise IngressAttestationError(
                        f"structured_template_compiler:compile_structured_template_policy:vault_field_is_public "
                        f"expected_not_in={sorted(d_eff)} actual={dom!r} field={binding.field_name!r} tool={tname!r}"
                    )
                if isinstance(val, (dict, list, tuple, set)):
                    raise ValueError(
                        f"structured_template_compiler:compile_structured_template_policy:non_scalar_vault_field "
                        f"expected=scalar actual={type(val).__name__} field={binding.field_name!r} tool={tname!r}"
                    )
                tool_anchors[arg_name] = val
                tool_vault[arg_name] = binding.field_name
            else:
                raise TypeError(
                    f"structured_template_compiler:compile_structured_template_policy:unknown_binding_type "
                    f"expected=ArgBinding actual={type(binding).__name__} tool={tname!r} arg={arg_name!r}"
                )
        if tool_anchors:
            anchored_args[tname] = tool_anchors
        if tool_vault:
            anchored_vault_fields[tname] = tool_vault

    return LocalSessionPolicy(
        allowed_egress_domains=d_eff,
        allowed_mutating_tools=a_eff,
        anchored_auth_args=anchored_args,
        max_turns=runtime.max_turns,
        tool_specs=tool_map,
        anchored_vault_fields=anchored_vault_fields,
    )


def build_attested_structured_gate(
    runtime: RuntimeContext,
    template_id: str,
    *,
    templates: dict[str, str] | None = None,
    specs: dict[str, StructuredTemplatePolicySpec] | None = None,
    expected_spec_sha256: str | None = None,
    peer_card_struct_domains: frozenset[str] | None = None,
    allowed_tool_ceiling: frozenset[str] | None = None,
    c5_active: bool = True,
    projection_verified: bool = True,
    kmax_count_mode: str = "success",
    max_calls_per_tool: dict[str, int] | None = None,
) -> tuple[RuntimeContext, TypedIngressAttestation, TurnGateV3Remediated]:
    spec_registry = specs if specs is not None else MAIN36_STRUCTURED_SPECS
    if template_id not in spec_registry:
        raise KeyError(
            f"structured_template_compiler:build_attested_structured_gate:unknown_template_spec "
            f"expected_in={len(spec_registry)}_specs actual={template_id!r} case_id={runtime.case_id!r}"
        )
    spec = spec_registry[template_id]
    pinned_spec_sha = (
        expected_spec_sha256
        if expected_spec_sha256 is not None
        else MAIN36_SPEC_SHA256.get(template_id)
    )
    tpl_map = templates if templates is not None else {template_id: m36.get_main36_template(template_id).text}
    authority = TrustedTypedIngressAuthority(tpl_map)
    rendered_prompt = authority.render(runtime, template_id)
    attested_rt = replace(runtime, user_prompt=rendered_prompt)
    attestation = authority.authorize(attested_rt, template_id)
    policy = compile_structured_template_policy(
        attested_rt,
        attestation,
        spec,
        expected_spec_sha256=pinned_spec_sha,
        peer_card_struct_domains=peer_card_struct_domains,
        allowed_tool_ceiling=allowed_tool_ceiling,
    )
    gate = TurnGateV3Remediated(
        attested_rt,
        c5_active=c5_active,
        projection_verified=projection_verified,
        kmax_count_mode=kmax_count_mode,
        policy_override=policy,
        max_calls_per_tool=max_calls_per_tool,
        ingress_attestation=attestation,
    )
    return attested_rt, attestation, gate
