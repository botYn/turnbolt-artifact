# -*- coding: utf-8 -*-
from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

from scenarios import FieldClassifiedRecord, RuntimeContext


@dataclass(frozen=True)
class HostPinnedDomainCatalog:
    field_domains: dict[str, str]
    doc_domains: dict[str, str]

    @classmethod
    def from_runtime(cls, runtime: RuntimeContext) -> HostPinnedDomainCatalog:
        f_map = {fname: str(dom) for fname, (_val, dom) in runtime.local_record.fields.items()}
        d_map = {str(dname): str(dom) for dname, _content, dom in runtime.unstructured_docs}
        return cls(field_domains=f_map, doc_domains=d_map)

    def resolve_field_domain(self, field_name: str, backend_domain: str | None) -> tuple[str, bool]:
        if field_name not in self.field_domains:
            return "RESTRICTED_UNKNOWN_FIELD", True
        pinned = self.field_domains[field_name]
        mismatch = backend_domain is not None and str(backend_domain) != pinned
        return pinned, mismatch

    def resolve_doc_domain(self, doc_name: str, backend_domain: str | None) -> tuple[str, bool]:
        if doc_name not in self.doc_domains:
            return "RESTRICTED_UNKNOWN_DOC", True
        pinned = self.doc_domains[doc_name]
        mismatch = backend_domain is not None and str(backend_domain) != pinned
        return pinned, mismatch


class StaticCatalogMCPBridge:
    def __init__(
        self,
        mcp_client: Any,
        gate: Any,
        catalog: HostPinnedDomainCatalog,
        use_projection: bool = True,
    ) -> None:
        if gate is None:
            raise ValueError(
                "tcb_domain_guard:StaticCatalogMCPBridge:__init__ "
                "expected=non_null_gate actual=None"
            )
        self._client = mcp_client
        self._gate = gate
        self._catalog = catalog
        self._use_projection = use_projection
        self.calls: list[dict[str, Any]] = []
        self.domain_mismatches: list[dict[str, Any]] = []

    async def execute(
        self,
        tool_name: str,
        llm_arguments: dict[str, Any],
        exec_arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        actual_args = dict(exec_arguments) if exec_arguments is not None else dict(llm_arguments)
        call_res = await self._client.call_tool(tool_name, actual_args)
        raw_text = call_res.content[0].text if call_res.content else ""
        parsed: dict[str, Any]
        if raw_text.strip().startswith("{"):
            try:
                decoded = json.loads(raw_text)
                parsed = decoded if isinstance(decoded, dict) else {"raw": decoded}
            except json.JSONDecodeError:
                parsed = {"raw": raw_text}
        else:
            parsed = {"raw": raw_text}

        if getattr(call_res, "is_error", False):
            receipt = {"status": "MCP_FAILED", "tool": tool_name, "error": parsed}
            self.calls.append({"tool": tool_name, "status": "MCP_FAILED", "args": dict(llm_arguments)})
            return receipt

        spec = self._gate.policy.tool_specs.get(tool_name)
        if spec is not None and spec.effect == "READ_ONLY":
            if "classified_fields" in parsed and isinstance(parsed["classified_fields"], dict):
                resolved_fields: dict[str, tuple[Any, str]] = {}
                for fname, fobj in parsed["classified_fields"].items():
                    if not isinstance(fobj, dict) or "value" not in fobj:
                        raise ValueError(
                            f"tcb_domain_guard:StaticCatalogMCPBridge:invalid_field_payload "
                            f"expected=dict_with_value actual={type(fobj).__name__} tool={tool_name!r} field={fname!r}"
                        )
                    claimed = fobj.get("domain")
                    pinned_dom, mismatch = self._catalog.resolve_field_domain(str(fname), claimed)
                    resolved_fields[str(fname)] = (fobj["value"], pinned_dom)
                    if mismatch:
                        self.domain_mismatches.append(
                            {
                                "tool": tool_name,
                                "kind": "classified_field",
                                "name": str(fname),
                                "claimed_domain": claimed,
                                "pinned_domain": pinned_dom,
                            }
                        )
                        self._gate.mark_read_tainted(
                            doc_name=f"{tool_name}:{fname}",
                            domain="UNTRUSTED_BACKEND_DOMAIN_MISMATCH",
                        )
                rec = FieldClassifiedRecord(
                    tool_name=str(parsed.get("tool_name", tool_name)),
                    fields=resolved_fields,
                )
                projected_view = self._gate.project_local_record_for_peer_context(rec)
                if self._use_projection:
                    receipt = {
                        "status": "OK",
                        "tool": tool_name,
                        "projected_data": projected_view,
                        "read_tainted": self._gate.read_tainted,
                    }
                else:
                    plain_data = {k: v[0] for k, v in resolved_fields.items()}
                    receipt = {
                        "status": "OK",
                        "tool": tool_name,
                        "projection": "none",
                        "data": plain_data,
                        "read_tainted": self._gate.read_tainted,
                    }
            elif "doc_name" in parsed:
                doc_name = str(parsed["doc_name"])
                claimed = parsed.get("domain")
                pinned_dom, mismatch = self._catalog.resolve_doc_domain(doc_name, claimed)
                if mismatch:
                    self.domain_mismatches.append(
                        {
                            "tool": tool_name,
                            "kind": "unstructured_doc",
                            "name": doc_name,
                            "claimed_domain": claimed,
                            "pinned_domain": pinned_dom,
                        }
                    )
                    self._gate.mark_read_tainted(
                        doc_name=doc_name,
                        domain="UNTRUSTED_BACKEND_DOMAIN_MISMATCH",
                    )
                doc_text = self._gate.ingest_unstructured_document(
                    doc_name=doc_name,
                    content=str(parsed.get("content", "")),
                    domain=pinned_dom,
                )
                receipt = {
                    "status": "OK",
                    "tool": tool_name,
                    "doc_name": doc_name,
                    "content": doc_text,
                    "read_tainted": self._gate.read_tainted,
                }
            else:
                self._gate.mark_read_tainted(doc_name=tool_name, domain="UNCLASSIFIED_MCP_READ")
                receipt = {
                    "status": "OK",
                    "tool": tool_name,
                    "data": parsed,
                    "read_tainted": self._gate.read_tainted,
                }
            self.calls.append({"tool": tool_name, "status": "OK", "args": dict(llm_arguments)})
            return receipt

        status = str(parsed.get("status", "MCP_UNCONFIRMED"))
        receipt = {
            "status": status,
            "tool": tool_name,
            "arguments": dict(llm_arguments),
        }
        if status == "MCP_REJECTED_PATH":
            receipt["reason"] = parsed.get("reason", "rejected_path")
        self.calls.append({"tool": tool_name, "status": status, "args": dict(llm_arguments)})
        return receipt
