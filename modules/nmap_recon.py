import logging
import ipaddress
import math
import re
import shutil
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

DEFAULT_CONFIG = {
    "enable_nmap": False,
    "nmap_scope_mode": "checkbox_only",
    "enforce_authorized_scope": False,
    "nmap_profile": "standard",
    "nmap_timeout": 150,
    "nmap_host_timeout": 150,
    "nmap_top_ports": 1000,
    "nmap_timing": "T3",
    "nmap_version_detection": True,
    "nmap_retry_count": 1,
    "nmap_udp_ports": [53, 67, 69, 123, 161, 500],
    "nmap_full_range_authorized": False,
    "discover_nmap_version": False,
    "allowed_scan_targets": [],
    "local_validation_mode": False,
    "local_validation_ports": [18080, 18443, 18081],
}

MAX_NMAP_PROCESS_TIMEOUT_SECONDS = 150.0
MAX_NMAP_HOST_TIMEOUT_SECONDS = 150.0
_NMAP_SCAN_SEMAPHORE = threading.BoundedSemaphore(1)
_SENSITIVE_ASSIGNMENT_PATTERN = re.compile(
    r"""(?i)(\b(?:password|passwd|token|secret|api[_-]?key|authorization|access[_-]?key)\b\s*[:=]\s*)(?:(["'])(.*?)\2|([^\s,;<>]+))"""
)
_BEARER_SECRET_PATTERN = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/\-=]+")


def _normalize_target(target: Any) -> str:
    if target is None:
        raise ValueError("Invalid target input")

    text = str(target).strip()
    if not text:
        raise ValueError("Invalid target input")

    if re.search(r"[\r\n;|&`$<>]", text):
        raise ValueError("Invalid target input")

    parsed = urlparse(text)
    if parsed.scheme and parsed.netloc:
        host = parsed.hostname or ""
        if host:
            return host.lower()

    if "/" in text:
        candidate = text.split("/", 1)[0]
        if candidate:
            text = candidate

    if text.startswith("http://") or text.startswith("https://"):
        parsed = urlparse(text)
        host = parsed.hostname or ""
        if host:
            return host.lower()

    if re.match(r"^[a-zA-Z0-9.-]+$", text):
        return text.lower()

    raise ValueError("Invalid target input")


def _is_authorized_target(target: str, config: Optional[Dict[str, Any]] = None) -> bool:
    config = config or DEFAULT_CONFIG
    allowed_targets = config.get("allowed_scan_targets") or []
    if not allowed_targets:
        return True

    normalized_allowed = {str(item).strip().lower() for item in allowed_targets if str(item).strip()}
    if not normalized_allowed:
        return True

    if target.lower() in normalized_allowed:
        return True
    try:
        ipaddress.ip_address(target)
        return False
    except ValueError:
        for allowed in normalized_allowed:
            try:
                ipaddress.ip_network(allowed, strict=False)
                return True
            except ValueError:
                try:
                    ipaddress.ip_address(allowed)
                    return True
                except ValueError:
                    continue
    return False


def _is_authorized_ip(address: str, config: Optional[Dict[str, Any]] = None) -> bool:
    config = config or DEFAULT_CONFIG
    allowed_targets = config.get("allowed_scan_targets") or []
    if not allowed_targets:
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    for allowed in allowed_targets:
        text = str(allowed).strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
            if ip in network:
                return True
        except ValueError:
            if text.lower() == address.lower():
                return True
    return False


def _get_scope_mode(config: Optional[Dict[str, Any]] = None) -> str:
    config = config or DEFAULT_CONFIG
    mode = str(config.get("nmap_scope_mode") or "checkbox_only").strip().lower()
    return mode if mode in {"checkbox_only", "allowlist"} else "checkbox_only"


def _should_enforce_scope(config: Optional[Dict[str, Any]] = None) -> bool:
    config = config or DEFAULT_CONFIG
    mode = _get_scope_mode(config)
    if mode == "allowlist":
        return True
    return bool(config.get("enforce_authorized_scope", False))


def _get_nmap_timeout(config: Optional[Dict[str, Any]] = None) -> float:
    config = config or DEFAULT_CONFIG
    default_timeout = float(DEFAULT_CONFIG.get("nmap_timeout", 150) or 150)
    timeout_value = config.get("nmap_timeout", default_timeout)

    if timeout_value in (None, ""):
        return default_timeout

    if isinstance(timeout_value, bool):
        return default_timeout

    try:
        timeout = float(timeout_value)
    except (TypeError, ValueError):
        return default_timeout

    if not math.isfinite(timeout) or timeout <= 0:
        return default_timeout

    return min(timeout, MAX_NMAP_PROCESS_TIMEOUT_SECONDS)


def _get_host_timeout(config: Optional[Dict[str, Any]] = None) -> float:
    config = config or DEFAULT_CONFIG
    value = config.get("nmap_host_timeout", DEFAULT_CONFIG["nmap_host_timeout"])
    if isinstance(value, bool):
        return float(DEFAULT_CONFIG["nmap_host_timeout"])
    try:
        timeout = float(value)
    except (TypeError, ValueError):
        return float(DEFAULT_CONFIG["nmap_host_timeout"])
    if not math.isfinite(timeout) or timeout <= 0:
        return float(DEFAULT_CONFIG["nmap_host_timeout"])
    return min(timeout, MAX_NMAP_HOST_TIMEOUT_SECONDS)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_ip_address(value: Any) -> Optional[str]:
    try:
        return ipaddress.ip_address(str(value)).compressed.lower()
    except ValueError:
        return None


def _is_loopback_ip(value: Any) -> bool:
    try:
        address = ipaddress.ip_address(str(value))
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return address.is_loopback
    except ValueError:
        return False


def _discover_nmap_version(executable: str) -> Optional[str]:
    try:
        completed = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        first_line = str(completed.stdout or "").strip().splitlines()
        if first_line:
            return first_line[0].strip()
        if completed.stderr:
            return str(completed.stderr).strip().splitlines()[0].strip()
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None


def _resolve_target_addresses(hostname: str) -> Dict[str, Any]:
    observed_at = _utc_now()
    addresses = []
    a_addresses = []
    aaaa_addresses = []
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
            address = sockaddr[0] if isinstance(sockaddr, tuple) else None
            if address and address not in addresses:
                addresses.append(address)
            if family == socket.AF_INET and address:
                a_addresses.append(address)
            if family == socket.AF_INET6 and address:
                aaaa_addresses.append(address)
    except (socket.gaierror, OSError) as exc:
        return {
            "resolved": [],
            "a_addresses": [],
            "aaaa_addresses": [],
            "error": type(exc).__name__,
            "error_detail": str(exc),
            "observed_at_utc": observed_at,
        }
    return {
        "resolved": addresses,
        "a_addresses": list(dict.fromkeys(a_addresses)),
        "aaaa_addresses": list(dict.fromkeys(aaaa_addresses)),
        "error": None,
        "observed_at_utc": observed_at,
    }


def _profile_configuration(config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    config = config or DEFAULT_CONFIG
    profile = str(config.get("nmap_profile") or "standard").strip().lower()
    if profile not in {"standard", "extended", "udp", "full_tcp"}:
        profile = "standard"
    top_ports = _coerce_int(config.get("nmap_top_ports"), 1000)
    if profile == "extended":
        top_ports = _coerce_int(config.get("nmap_extended_top_ports", 2000), 2000)
        top_ports = min(max(top_ports, 2000), 2000)
        if bool(config.get("nmap_full_range_authorized", False)):
            top_ports = 65535
    elif profile == "full_tcp":
        top_ports = 65535 if bool(config.get("nmap_full_range_authorized", False)) else 1000
    else:
        top_ports = min(max(top_ports, 1), 1000)
    return {"profile": profile, "top_ports": top_ports}


def _coerce_int(value: Any, default: int) -> int:
    if isinstance(value, bool):
        return default

    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _build_command(target: str, config: Optional[Dict[str, Any]] = None) -> List[str]:
    config = config or DEFAULT_CONFIG
    profile = _profile_configuration(config)
    timing = str(config.get("nmap_timing", "T3") or "T3").strip().upper()
    timing = timing if re.fullmatch(r"T[0-5]", timing) else "T3"
    version_detection = bool(config.get("nmap_version_detection", True))
    host_timeout = _get_host_timeout(config)
    if bool(config.get("local_validation_mode", False)):
        ports = config.get("local_validation_ports") or DEFAULT_CONFIG["local_validation_ports"]
        valid_ports = []
        for port in ports:
            coerced = _coerce_int(port, 0)
            if 1 <= coerced <= 65535 and coerced not in valid_ports:
                valid_ports.append(coerced)
        if not valid_ports:
            valid_ports = list(DEFAULT_CONFIG["local_validation_ports"])
        command = ["nmap", "-sT", "-" + timing, "-p", ",".join(str(port) for port in valid_ports), "--reason"]
    elif profile["profile"] == "udp":
        udp_ports = config.get("nmap_udp_ports") or DEFAULT_CONFIG["nmap_udp_ports"]
        if isinstance(udp_ports, list):
            valid_ports = []
            for port in udp_ports:
                coerced = _coerce_int(port, 0)
                if 1 <= coerced <= 65535 and coerced not in valid_ports:
                    valid_ports.append(coerced)
            udp_ports = valid_ports[:32] or DEFAULT_CONFIG["nmap_udp_ports"]
        else:
            udp_ports = DEFAULT_CONFIG["nmap_udp_ports"]
        command = ["nmap", "-sU", "-" + timing, "-p", ",".join(str(port) for port in udp_ports), "--reason"]
    else:
        command = ["nmap", "-sT", "-" + timing]
        if profile["top_ports"] >= 65535:
            command.append("-p-")
        else:
            command.extend(["--top-ports", str(profile["top_ports"])])
        command.append("--reason")
    if version_detection:
        command.extend(["-sV", "--version-light"])
    command.extend([f"--host-timeout", f"{int(host_timeout)}s", "-oX", "-", target])
    return command


def _build_phase_command(phase: str, target: str, config: Optional[Dict[str, Any]] = None) -> List[str]:
    config = dict(config or DEFAULT_CONFIG)
    if phase == "phase1":
        config["nmap_profile"] = "standard"
    return _build_command(target, config)


def _build_target_port_command(
    target: str,
    port: int,
    config: Optional[Dict[str, Any]] = None,
) -> List[str]:
    config = config or DEFAULT_CONFIG
    timing = str(config.get("nmap_timing", "T3") or "T3").strip().upper()
    timing = timing if re.fullmatch(r"T[0-5]", timing) else "T3"
    command = ["nmap", "-sT", "-" + timing, "-p", str(port), "--reason"]
    if bool(config.get("nmap_version_detection", True)):
        command.extend(["-sV", "--version-light"])
    command.extend([
        "--host-timeout",
        f"{int(_get_host_timeout(config))}s",
        "-oX",
        "-",
        target,
    ])
    return command


def _get_phase_timeout(phase: str, config: Optional[Dict[str, Any]] = None) -> float:
    config = config or DEFAULT_CONFIG
    base_timeout = _get_nmap_timeout(config)
    phase1_timeout = config.get("nmap_phase1_timeout")
    phase2_timeout = config.get("nmap_phase2_timeout")
    phase3_timeout = config.get("nmap_phase3_timeout")

    if phase == "phase1":
        if phase1_timeout not in (None, ""):
            return _get_nmap_timeout({**config, "nmap_timeout": phase1_timeout})
        return max(5.0, base_timeout / 4.0)
    if phase == "phase3":
        if phase3_timeout not in (None, ""):
            return _get_nmap_timeout({**config, "nmap_timeout": phase3_timeout})
        return base_timeout
    if phase == "phase2":
        if phase2_timeout not in (None, ""):
            return _get_nmap_timeout({**config, "nmap_timeout": phase2_timeout})
        return base_timeout
    return base_timeout


def _build_result(
    target: str,
    *,
    status: str = "skipped",
    result_class: str = "SKIPPED",
    reason_code: str = "UNKNOWN",
    reason: Optional[str] = None,
    raw_summary: str = "",
    error: Optional[str] = None,
    parse_status: str = "skipped",
    nmap_installed: bool = False,
    scan_duration_seconds: float = 0.0,
    command_args: Optional[List[str]] = None,
    scope_mode: Optional[str] = None,
    authorization_confirmed: Optional[bool] = None,
    ports: Optional[List[Dict[str, Any]]] = None,
    additional: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    result = {
        "source": "nmap",
        "evidence_type": "authorized_active_recon",
        "target": target,
        "status": status,
        "ports": ports or [],
        "raw_summary": raw_summary,
        "error": error,
        "nmap_installed": nmap_installed,
        "scan_duration_seconds": scan_duration_seconds,
        "command_args": command_args or [],
        "parse_status": parse_status,
        "result_class": result_class,
        "reason_code": reason_code,
        "reason": reason or error,
        "scope_mode": scope_mode,
        "authorization_confirmed": authorization_confirmed,
    }
    if additional:
        result.update(additional)
    return result


def _classify_error(error_text: str) -> Dict[str, str]:
    text = str(error_text or "").lower()
    if "temporary failure in name resolution" in text or "failed to resolve" in text or "could not resolve" in text:
        return {"result_class": "FAILED", "reason_code": "DNS_FAILURE", "reason": "DNS Failure"}
    if "permission denied" in text or "operation not permitted" in text or "access is denied" in text:
        return {"result_class": "FAILED", "reason_code": "PERMISSION_FAILURE", "reason": "Permission Failure"}
    if "host seems down" in text or "no hosts are up" in text:
        return {"result_class": "FAILED", "reason_code": "HOST_DISCOVERY_FAILED", "reason": "Host Discovery Failed"}
    if "firewall" in text or "filtered" in text or "denied" in text or "blocked" in text:
        return {"result_class": "FAILED", "reason_code": "FIREWALL_FILTERING", "reason": "Firewall Filtering"}
    if "timeout" in text or "timed out" in text:
        return {"result_class": "TIMEOUT", "reason_code": "TIMEOUT", "reason": "Timeout"}
    if "connection refused" in text or "failed to connect" in text or "network is unreachable" in text or "no route to host" in text:
        return {"result_class": "FAILED", "reason_code": "CONNECTION_FAILURE", "reason": "Connection Failure"}
    return {"result_class": "FAILED", "reason_code": "UNKNOWN", "reason": "Unknown"}


def _normalize_nmap_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        text = value.strip()
        return _sanitize_sensitive_text(text) or None
    text = str(value).strip()
    return _sanitize_sensitive_text(text) or None


def _sanitize_sensitive_text(value: Any) -> str:
    text = str(value or "")

    def redact_assignment(match: re.Match) -> str:
        prefix = match.group(1)
        quote = match.group(2)
        if quote:
            return f"{prefix}{quote}[REDACTED]{quote}"
        return f"{prefix}[REDACTED]"

    text = _BEARER_SECRET_PATTERN.sub(r"\1 [REDACTED]", text)
    return _SENSITIVE_ASSIGNMENT_PATTERN.sub(redact_assignment, text)


def _extract_service_value(service: Optional[ET.Element], attribute_name: str) -> Optional[str]:
    if service is None:
        return None

    attr_value = service.get(attribute_name)
    if attr_value is not None:
        normalized = _normalize_nmap_text(attr_value)
        if normalized is not None:
            return normalized

    child = service.find(attribute_name)
    if child is None:
        return None

    text = "".join(child.itertext()).strip()
    return text or None


def _parse_nmap_xml(xml_text: str, target: str, expected_ip: Optional[str] = None) -> Dict[str, Any]:
    if not xml_text or not str(xml_text).strip():
        return _build_result(
            target,
            status="FAILED",
            result_class="FAILED",
            reason_code="EMPTY_OUTPUT",
            reason="Empty Output",
            raw_summary="",
            error="Nmap produced no output.",
            parse_status="empty",
        )

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return _build_result(
            target,
            status="FAILED",
            result_class="FAILED",
            reason_code="PARSER_FAILURE",
            reason="Parser Failure",
            raw_summary="",
            error=f"Nmap output could not be parsed: {exc}",
            parse_status="error",
            additional={"xml_complete": False, "parsed_hosts": 0, "parsed_ports": 0},
        )
    except Exception as exc:
        return _build_result(
            target,
            status="FAILED",
            result_class="FAILED",
            reason_code="PARSER_FAILURE",
            reason="Parser Failure",
            raw_summary="",
            error=f"Nmap output could not be parsed: {exc}",
            parse_status="error",
            additional={"xml_complete": False, "parsed_hosts": 0, "parsed_ports": 0},
        )
    if root.tag.lower() != "nmaprun":
        return _build_result(
            target, status="FAILED", result_class="FAILED",
            reason_code="PARSER_FAILURE", reason="Parser Failure",
            error="Nmap XML root element was not nmaprun.", parse_status="error",
            additional={"xml_complete": False, "parsed_hosts": 0, "parsed_ports": 0},
        )

    hosts = list(root.findall("host"))
    ports = []
    parsed_hosts = 0
    unverified_hosts = 0
    down_hosts = 0
    source_ips = []
    extraport_summaries = []
    port_data_observations = 0
    ambiguous_port_count = 0
    duplicate_keys = set()
    invalid_port_attributes = 0
    valid_states = {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}
    try:
        for host in hosts:
            host_status = host.find("./status")
            host_state = str(host_status.get("state") or "").strip().lower() if host_status is not None else ""
            address_values = []
            for address in host.findall("./address[@addr]"):
                address_value = address.get("addr")
                if _canonical_ip_address(address_value):
                    address_values.append(address_value)
            expected_address = _canonical_ip_address(expected_ip)
            source_ip = next(
                (value for value in address_values if _canonical_ip_address(value) == expected_address),
                address_values[0] if address_values else None,
            )
            if source_ip:
                source_ips.append(source_ip)
            if host_state == "down":
                down_hosts += 1
                continue
            if host_state != "up":
                unverified_hosts += 1
                continue
            parsed_hosts += 1
            ports_element = host.find("./ports")
            if ports_element is None:
                continue
            for port in ports_element.findall("./port"):
                port_data_observations += 1
                port_id_text = str(port.get("portid") or "").strip()
                if not port_id_text.isdigit():
                    invalid_port_attributes += 1
                    continue
                port_id = int(port_id_text)
                if not 1 <= port_id <= 65535:
                    invalid_port_attributes += 1
                    continue
                protocol = str(port.get("protocol") or "").strip().lower()
                if protocol not in {"tcp", "udp"}:
                    invalid_port_attributes += 1
                    continue
                state_element = port.find("./state")
                if state_element is None:
                    invalid_port_attributes += 1
                    continue
                state = str(state_element.get("state") or "").strip().lower()
                if state not in valid_states:
                    invalid_port_attributes += 1
                    continue
                if state in {"filtered", "unfiltered", "open|filtered", "closed|filtered"}:
                    ambiguous_port_count += 1
                reason = _normalize_nmap_text(state_element.get("reason"))
                service = port.find("./service")
                service_name = _normalize_nmap_text(service.get("name") if service is not None else None)
                product = _extract_service_value(service, "product")
                version = _extract_service_value(service, "version")
                extra_info = _extract_service_value(service, "extrainfo")
                tunnel = _extract_service_value(service, "tunnel")
                ostype = _extract_service_value(service, "ostype")
                servicefp = _extract_service_value(service, "servicefp")
                has_product = bool(product)
                has_version = bool(version)
                has_service = bool(service_name)
                confidence = (
                    "high" if has_product and has_version and has_service
                    else "medium" if has_product and has_service
                    else "low" if has_service
                    else "very_low"
                )
                key = (protocol, port_id)
                if key in duplicate_keys:
                    continue
                duplicate_keys.add(key)
                ports.append({
                    "port": port_id,
                    "protocol": protocol,
                    "state": state,
                    "reason": reason,
                    "service": service_name,
                    "product": product,
                    "version": version,
                    "extra_info": extra_info,
                    "tunnel": tunnel,
                    "ostype": ostype,
                    "servicefp": servicefp,
                    "confidence": confidence,
                    "detection_method": "nmap",
                    "source_ip": source_ip,
                    "observation_timestamp_utc": _utc_now(),
                    "version_visibility": "Visible" if has_version else "Hidden",
                    "version_visibility_reason": None if has_version else "No version information exposed by target.",
                })
            for summary in ports_element.findall("./extraports"):
                summary_state = str(summary.get("state") or "").strip().lower()
                summary_count_text = str(summary.get("count") or "").strip()
                if summary_state not in valid_states or not summary_count_text.isdigit():
                    invalid_port_attributes += 1
                    continue
                summary_count = int(summary_count_text)
                port_data_observations += 1
                if summary_state in {"filtered", "unfiltered", "open|filtered", "closed|filtered"}:
                    ambiguous_port_count += summary_count
                extraport_summaries.append({
                    "state": summary_state,
                    "count": summary_count,
                    "source_ip": source_ip,
                })
    except Exception as exc:
        return _build_result(
            target, status="FAILED", result_class="FAILED",
            reason_code="PARSER_FAILURE", reason="Parser Failure",
            error=f"Nmap output could not be parsed: {exc}",
            parse_status="error",
            additional={"xml_complete": False, "parsed_hosts": 0, "parsed_ports": 0},
        )

    finished = root.find("./runstats/finished")
    finish_exit = str(finished.get("exit") or "").strip().lower() if finished is not None else ""
    finish_error = _normalize_nmap_text(finished.get("errormsg")) if finished is not None else None
    xml_complete = finished is not None and finish_exit == "success"
    host_counts = root.find("./runstats/hosts")
    hosts_up = _coerce_int(host_counts.get("up"), 0) if host_counts is not None else None
    hosts_down = _coerce_int(host_counts.get("down"), 0) if host_counts is not None else None
    port_data_missing = parsed_hosts > 0 and port_data_observations == 0
    open_port_count = sum(1 for port in ports if port["state"] == "open") + sum(
        summary["count"] for summary in extraport_summaries if summary["state"] == "open"
    )
    internal_host_timeout = any(
        host.get("timedout") == "true"
        or (
            host.find("./status") is not None
            and "timeout" in str(host.find("./status").get("reason") or "").lower()
        )
        for host in hosts
    )
    if invalid_port_attributes:
        status = "FAILED"
        result_class = "FAILED"
        reason_code = "PARSER_FAILURE"
        reason = "Parser Failure"
        raw_summary = "Nmap XML contained malformed port attributes."
    elif internal_host_timeout:
        status = "TIMED_OUT"
        result_class = "TIMEOUT"
        reason_code = "NMAP_INTERNAL_TIMEOUT"
        reason = "Timeout"
        raw_summary = "Nmap reported an internal host timeout."
    elif finish_exit == "error":
        finish_classification = _classify_error(finish_error or "")
        status = "TIMED_OUT" if finish_classification["result_class"] == "TIMEOUT" else "FAILED"
        result_class = finish_classification["result_class"]
        reason_code = finish_classification["reason_code"] if finish_classification["reason_code"] != "UNKNOWN" else "NMAP_FINISH_ERROR"
        reason = finish_classification["reason"]
        raw_summary = finish_error or "Nmap XML reported an unsuccessful run."
    elif parsed_hosts == 0 and down_hosts > 0 or parsed_hosts == 0 and hosts_up == 0 and (hosts_down or 0) > 0:
        status = "FAILED"
        result_class = "FAILED"
        reason_code = "HOST_DISCOVERY_FAILED"
        reason = "Host Discovery Failed"
        raw_summary = "Nmap did not discover the target host as up; no no-open-ports conclusion is available."
    elif parsed_hosts == 0 and (unverified_hosts > 0 or hosts):
        status = "FAILED"
        result_class = "FAILED"
        reason_code = "HOST_STATUS_UNVERIFIED"
        reason = "Host Status Unverified"
        raw_summary = "Nmap output did not confirm that a host was up."
    elif parsed_hosts == 0:
        status = "FAILED"
        result_class = "FAILED"
        reason_code = "HOST_DISCOVERY_FAILED"
        reason = "Host Discovery Failed"
        raw_summary = "Nmap output contained no discovered host."
    elif not xml_complete:
        status = "PARTIAL" if ports else "FAILED"
        result_class = "PARTIAL" if ports else "FAILED"
        reason_code = "INCOMPLETE_XML"
        reason = "Incomplete XML"
        raw_summary = (
            f"Nmap XML was incomplete but contained {len(ports)} validated port observation(s)."
            if ports else "Nmap XML did not contain successful run-completion statistics."
        )
    elif port_data_missing:
        status = "FAILED"
        result_class = "FAILED"
        reason_code = "PORT_DATA_MISSING"
        reason = "Port Data Missing"
        raw_summary = "Nmap reported the host up but supplied no port states or port-state summary."
    elif open_port_count:
        status = "COMPLETED_WITH_OPEN_PORTS"
        result_class = "SUCCESS"
        reason_code = "SUCCESS"
        reason = status
        summary_only_open_ports = max(0, open_port_count - sum(1 for port in ports if port["state"] == "open"))
        raw_summary = (
            f"Nmap reported {open_port_count} open port(s) for {target}, including "
            f"{summary_only_open_ports} summarized without individual port details."
            if summary_only_open_ports
            else f"Nmap reported {open_port_count} open port(s) for {target}."
        )
    elif ambiguous_port_count:
        status = "PARTIAL"
        result_class = "PARTIAL"
        reason_code = "INCONCLUSIVE_PORT_STATES"
        reason = "Inconclusive Port States"
        raw_summary = (
            f"Nmap completed with {ambiguous_port_count} filtered or ambiguous port state(s); "
            "a no-open-ports conclusion is not supported."
        )
    else:
        status = "COMPLETED_NO_OPEN_PORTS"
        result_class = "SUCCESS"
        reason_code = "NO_OPEN_PORTS"
        reason = status
        raw_summary = "Nmap completed, but no open ports were found."

    return _build_result(
        target,
        status=status,
        result_class=result_class,
        reason_code=reason_code,
        reason=reason,
        raw_summary=raw_summary,
        error=None if result_class == "SUCCESS" else raw_summary,
        parse_status="error" if invalid_port_attributes else ("success" if xml_complete else "partial"),
        ports=ports,
        additional={
            "xml_complete": xml_complete,
            "xml_finish_exit": finish_exit or None,
            "xml_finish_error": finish_error,
            "internal_host_timeout": internal_host_timeout,
            "parsed_hosts": parsed_hosts,
            "unverified_hosts": unverified_hosts,
            "down_hosts": down_hosts,
            "hosts_up": hosts_up,
            "hosts_down": hosts_down,
            "parsed_ports": len(ports),
            "open_port_count": open_port_count,
            "extraport_summaries": extraport_summaries,
            "ambiguous_port_count": ambiguous_port_count,
            "port_data_missing": port_data_missing,
            "source_ips": sorted(set(source_ips)),
        },
    )


def _detect_edge_infrastructure(passive_evidence: Optional[Dict[str, Any]] = None) -> bool:
    passive_evidence = passive_evidence or {}
    haystack = " ".join(
        [
            str(passive_evidence.get("server_header") or ""),
            str(passive_evidence.get("banner") or ""),
            str(passive_evidence.get("technologies") or ""),
            str(passive_evidence.get("technology") or ""),
            str(passive_evidence.get("technology_guess") or ""),
            str(passive_evidence.get("detected_waf") or ""),
            str(passive_evidence.get("detected_cdn") or ""),
            str(passive_evidence.get("reverse_proxy") or ""),
        ]
    ).lower()
    edge_markers = ["cloudflare", "cdn", "waf", "akamai", "fastly", "cloudfront", "stackpath", "sucuri", "imperva", "incapsula"]
    return any(marker in haystack for marker in edge_markers)


class AdaptiveScanOrchestrator:
    def __init__(self, target: Any, enabled: bool, confirm_authorized: bool, config: Optional[Dict[str, Any]] = None):
        self.target = target
        self.enabled = enabled
        self.confirm_authorized = confirm_authorized
        self.config = config or DEFAULT_CONFIG
        self.normalized_target = None
        self.started_at = time.perf_counter()
        self.executable = shutil.which("nmap")
        self.nmap_installed = bool(self.executable)
        self.nmap_version = None
        self.resolution = {"resolved": [], "error": None, "observed_at_utc": None}
        self.selected_ip = None
        self.scope_validation = {"status": "not_evaluated", "reason": "Scope validation was not evaluated."}
        self.scope_mode = _get_scope_mode(self.config)
        self.enforce_scope = _should_enforce_scope(self.config)
        self.command: List[str] = []
        self.retry_performed = False
        self.retry_reason = None
        self.explicit_target_port: Optional[int] = None

    def _finalize_result(
        self,
        result: Dict[str, Any],
        phase: str,
        retry_performed: bool = False,
        retry_reason: Optional[str] = None,
        attempts: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        result["scan_phase"] = phase
        result["retry_performed"] = retry_performed
        result["retry_reason"] = retry_reason
        result["execution_attempts"] = attempts or []
        result["process_retries"] = sum(
            1 for attempt in result["execution_attempts"]
            if attempt.get("phase") == "phase3"
        )
        result["scan_status"] = self._derive_scan_status(result)
        result["scan_reliability"] = self._derive_scan_reliability(result)
        result["recommendation"] = self._derive_recommendation(result)
        for key in ("stdout", "stderr", "xml_output", "error"):
            if result.get(key) is not None:
                result[key] = _sanitize_sensitive_text(result[key])
        return result

    def _derive_scan_status(self, result: Dict[str, Any]) -> str:
        status = str(result.get("status") or "UNKNOWN")
        labels = {
            "NOT_INSTALLED": "Not Installed",
            "SKIPPED": "Skipped",
            "BLOCKED_BY_SCOPE": "Blocked by Scope",
            "BLOCKED_BY_AUTHORIZATION": "Blocked by Authorization",
            "RUNNING": "Running",
            "COMPLETED_WITH_OPEN_PORTS": "Completed Successfully",
            "COMPLETED_NO_OPEN_PORTS": "Completed Successfully",
            "TIMED_OUT": "Timed Out",
            "FAILED": "Failed",
            "PARTIAL": "Completed Partially",
        }
        return labels.get(status, status.title())

    def _derive_scan_reliability(self, result: Dict[str, Any]) -> str:
        status = str(result.get("status") or "UNKNOWN")
        if status in {"COMPLETED_WITH_OPEN_PORTS", "COMPLETED_NO_OPEN_PORTS"}:
            if result.get("xml_complete") is True and result.get("target_matches_selected_ip") is True:
                if result.get("retry_performed") or result.get("multiple_resolved_addresses"):
                    return "Medium"
                return "High"
            return "Low"
        if status == "PARTIAL":
            return "Low"
        if status in {"TIMED_OUT", "FAILED", "BLOCKED_BY_SCOPE", "BLOCKED_BY_AUTHORIZATION", "NOT_INSTALLED"}:
            return "Low"
        if status in {"SKIPPED", "RUNNING"}:
            return "Unknown"
        return "Unknown"

    def _derive_recommendation(self, result: Dict[str, Any]) -> str:
        reason_code = str(result.get("reason_code") or "")
        status = str(result.get("status") or "")
        if status in {"TIMED_OUT", "PARTIAL"}:
            return "Passive analysis remains valid. Active validation could not fully complete."
        if status == "COMPLETED_NO_OPEN_PORTS":
            return "No open ports were detected during the completed scan."
        if reason_code == "AUTHORIZATION_DISABLED":
            return "Authorization was not confirmed, so no active scan was performed."
        if reason_code == "PARSER_FAILURE":
            return "The scan completed, but the XML output could not be parsed reliably."
        return "No additional recommendation available."

    def _apply_scan_context(self, result: Dict[str, Any]) -> Dict[str, Any]:
        result["dns_observation"] = dict(self.resolution)
        result["resolved_ip_addresses"] = list(self.resolution.get("resolved") or [])
        result["a_addresses"] = list(self.resolution.get("a_addresses") or [])
        result["aaaa_addresses"] = list(self.resolution.get("aaaa_addresses") or [])
        result["resolved_ip_count"] = len(result["resolved_ip_addresses"])
        result["multiple_resolved_addresses"] = result["resolved_ip_count"] > 1
        result["selected_ip_address"] = self.selected_ip
        result["target_identity_basis"] = (
            "Selected from the recorded DNS observation; the XML host address must match this IP."
            if self.selected_ip else "No DNS-selected IP was available."
        )
        result["scope_validation"] = dict(self.scope_validation)
        result["authorization_decision"] = "confirmed" if self.confirm_authorized else "rejected"
        result["origin_server_evidence"] = False

        profile = _profile_configuration(self.config)
        result["scan_profile"] = profile["profile"]
        result["nmap_profile"] = profile["profile"]
        result["scan_coverage"] = self._describe_command_coverage(result.get("command_args") or [])
        result["protocol_coverage"] = (
            "udp" if "-sU" in (result.get("command_args") or [])
            else "tcp" if "-sT" in (result.get("command_args") or [])
            else "unknown"
        )
        result["address_coverage"] = "one selected resolved IP" if self.selected_ip else "no IP selected"

        expected_ip = self._canonical_ip(self.selected_ip)
        observed_ips = {
            canonical
            for value in (result.get("source_ips") or [])
            if (canonical := self._canonical_ip(value)) is not None
        }
        identity_matches = bool(
            expected_ip
            and result.get("parsed_hosts") == 1
            and observed_ips == {expected_ip}
        )
        result["target_matches_selected_ip"] = identity_matches
        result["target_identity_status"] = (
            "confirmed" if identity_matches
            else "mismatch" if observed_ips
            else "unverified"
        )

        if result.get("result_class") in {"SUCCESS", "PARTIAL"} and not identity_matches:
            result["unattributed_port_observations"] = len(result.get("ports") or [])
            result["ports"] = []
            result["status"] = "FAILED"
            result["result_class"] = "FAILED"
            result["reason_code"] = "TARGET_IDENTITY_MISMATCH" if observed_ips else "TARGET_IDENTITY_UNVERIFIED"
            result["reason"] = "Target Identity Mismatch" if observed_ips else "Target Identity Unverified"
            result["raw_summary"] = (
                "Nmap XML host addresses did not uniquely match the selected IP; port observations were not attributed to the target."
                if observed_ips
                else "Nmap XML did not identify a host address matching the selected IP; port observations were not attributed to the target."
            )
            result["error"] = result["raw_summary"]
        return result

    @staticmethod
    def _canonical_ip(value: Any) -> Optional[str]:
        return _canonical_ip_address(value)

    @staticmethod
    def _describe_command_coverage(command_args: List[str]) -> str:
        if "-sU" in command_args:
            if "-p" in command_args:
                ports_index = command_args.index("-p") + 1
                return f"UDP ports {command_args[ports_index]}"
            return "UDP ports unspecified"
        if "-p-" in command_args:
            return "TCP ports 1-65535"
        if "--top-ports" in command_args:
            ports_index = command_args.index("--top-ports") + 1
            return f"TCP top {command_args[ports_index]} ports"
        if "-p" in command_args:
            ports_index = command_args.index("-p") + 1
            if ports_index < len(command_args):
                return f"TCP ports {command_args[ports_index]}"
        return "TCP coverage unspecified"

    @staticmethod
    def _attempt_record(phase: str, result: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "phase": phase,
            "status": result.get("status"),
            "reason_code": result.get("reason_code"),
            "command_args": list(result.get("command_args") or []),
            "process_return_code": result.get("process_return_code"),
            "process_timed_out": bool(result.get("process_timed_out")),
            "configured_timeout_seconds": result.get("configured_timeout_seconds"),
            "process_duration_seconds": result.get("process_duration_seconds"),
            "timeout_reason": result.get("timeout_reason"),
            "xml_parse_status": result.get("xml_parse_status") or result.get("parse_status"),
            "xml_complete": result.get("xml_complete", False),
            "target_matches_selected_ip": result.get("target_matches_selected_ip"),
            "scan_profile": result.get("scan_profile"),
            "scan_coverage": AdaptiveScanOrchestrator._describe_command_coverage(
                result.get("command_args") or []
            ),
            "stdout": _sanitize_sensitive_text(result.get("stdout") or ""),
            "stderr": _sanitize_sensitive_text(result.get("stderr") or ""),
        }

    def _execute_phase(self, phase: str) -> Dict[str, Any]:
        scan_target = self.selected_ip or self.normalized_target
        self.command = (
            _build_target_port_command(
                scan_target,
                self.explicit_target_port,
                self.config,
            )
            if phase == "url_port" and self.explicit_target_port is not None
            else _build_phase_command(phase, scan_target, self.config)
        )
        timeout_seconds = _get_phase_timeout(phase, self.config)
        executable = self.executable or "nmap"
        process_args = [executable] + self.command[1:]
        if bool(self.config.get("local_validation_mode", False)):
            selected = str(self.selected_ip or "")
            if not _is_loopback_ip(selected):
                return _build_result(
                    self.normalized_target,
                    status="BLOCKED_BY_SCOPE",
                    result_class="BLOCKED_BY_SCOPE",
                    reason_code="LOCAL_VALIDATION_REVALIDATION_FAILED",
                    reason="Local Validation Revalidation Failed",
                    raw_summary="Local Validation Mode revalidated the selected IP and refused Nmap execution.",
                    error="The revalidated selected IP was not loopback.",
                    parse_status="skipped",
                    nmap_installed=self.nmap_installed,
                    scan_duration_seconds=0.0,
                    command_args=[],
                    scope_mode="local_validation",
                    authorization_confirmed=self.confirm_authorized,
                )
        started_at_utc = _utc_now()
        process_start = time.perf_counter()
        logger.info("Nmap phase=%s target=%s executable=%s args=%s timeout=%s", phase, self.normalized_target, executable, process_args, timeout_seconds)
        try:
            completed = subprocess.run(
                process_args,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            logger.info("Nmap phase=%s timed out target=%s", phase, self.normalized_target)
            partial_stdout = exc.stdout
            if isinstance(partial_stdout, bytes):
                partial_stdout = partial_stdout.decode("utf-8", "replace")
            partial_stderr = exc.stderr
            if isinstance(partial_stderr, bytes):
                partial_stderr = partial_stderr.decode("utf-8", "replace")
            parsed = _parse_nmap_xml(partial_stdout or "", self.normalized_target, self.selected_ip)
            has_partial = bool(parsed.get("ports"))
            status = "PARTIAL" if has_partial else "TIMED_OUT"
            result_class = "PARTIAL" if has_partial else "TIMEOUT"
            reason_code = "PARTIAL_TIMEOUT_OUTPUT" if has_partial else "TIMEOUT"
            return _build_result(
                self.normalized_target,
                status=status,
                result_class=result_class,
                reason_code=reason_code,
                reason="Timeout",
                raw_summary="Nmap timed out with recoverable observations." if has_partial else "Nmap application timeout occurred before a completed result was produced.",
                error=None if has_partial else "Nmap scan timed out.",
                parse_status="partial" if has_partial else "timeout",
                nmap_installed=True,
                scan_duration_seconds=round(time.perf_counter() - self.started_at, 3),
                command_args=process_args,
                scope_mode=self.scope_mode,
                authorization_confirmed=self.confirm_authorized,
                ports=parsed.get("ports") or [],
                additional={
                    "executable": executable,
                    "nmap_version": self.nmap_version,
                    "started_at_utc": started_at_utc,
                    "ended_at_utc": _utc_now(),
                    "configured_timeout_seconds": timeout_seconds,
                    "process_duration_seconds": round(time.perf_counter() - process_start, 3),
                    "process_timed_out": True,
                    "timeout_reason": "application_process_timeout",
                    "termination_succeeded": True,
                    "process_return_code": None,
                    "stdout": partial_stdout or "",
                    "stderr": partial_stderr or "",
                    "xml_output": partial_stdout or "",
                    "xml_complete": False,
                    "xml_parse_status": parsed.get("parse_status"),
                    "parsed_hosts": parsed.get("parsed_hosts", 0),
                    "parsed_ports": len(parsed.get("ports") or []),
                    "source_ips": parsed.get("source_ips") or [],
                    "hostname": self.normalized_target,
                    "resolved_ip_addresses": self.resolution["resolved"],
                    "selected_ip_address": self.selected_ip,
                    "scope_validation": self.scope_validation,
                    "authorization_decision": "confirmed" if self.confirm_authorized else "rejected",
                    "target_matches_selected_ip": False,
                    "process_retries": 0,
                    "scan_profile": _profile_configuration(self.config)["profile"],
                },
            )
        except FileNotFoundError:
            logger.info("Nmap phase=%s executable was not found target=%s", phase, self.normalized_target)
            return _build_result(
                self.normalized_target,
                status="NOT_INSTALLED",
                result_class="SKIPPED",
                reason_code="NMAP_NOT_INSTALLED",
                reason="Nmap Not Installed",
                raw_summary="",
                error="Nmap executable was not found.",
                parse_status="error",
                nmap_installed=False,
                scan_duration_seconds=round(time.perf_counter() - self.started_at, 3),
                command_args=self.command,
                scope_mode=self.scope_mode,
                authorization_confirmed=self.confirm_authorized,
                additional={
                    "executable": executable,
                    "started_at_utc": started_at_utc,
                    "ended_at_utc": _utc_now(),
                    "configured_timeout_seconds": timeout_seconds,
                    "process_duration_seconds": round(time.perf_counter() - process_start, 3),
                    "process_timed_out": False,
                    "timeout_reason": None,
                    "process_return_code": None,
                    "stdout": "",
                    "stderr": "",
                    "xml_output": "",
                    "xml_complete": False,
                    "xml_parse_status": "not_started",
                },
            )
        except OSError as exc:
            logger.info("Nmap phase=%s failed target=%s error=%s", phase, self.normalized_target, exc)
            classification = _classify_error(str(exc))
            return _build_result(
                self.normalized_target,
                status="TIMED_OUT" if classification["result_class"] == "TIMEOUT" else "FAILED",
                result_class=classification["result_class"],
                reason_code=classification["reason_code"],
                reason=classification["reason"],
                raw_summary="",
                error=f"Nmap scan failed: {exc}",
                parse_status="error",
                nmap_installed=True,
                scan_duration_seconds=round(time.perf_counter() - self.started_at, 3),
                command_args=self.command,
                scope_mode=self.scope_mode,
                authorization_confirmed=self.confirm_authorized,
                additional={
                    "executable": executable,
                    "process_return_code": None,
                    "process_timed_out": False,
                    "process_duration_seconds": round(time.perf_counter() - process_start, 3),
                    "started_at_utc": started_at_utc,
                    "ended_at_utc": _utc_now(),
                    "configured_timeout_seconds": timeout_seconds,
                    "stdout": "",
                    "stderr": "",
                    "xml_output": "",
                    "xml_complete": False,
                    "xml_parse_status": "not_started",
                },
            )
        except Exception as exc:
            logger.info("Nmap phase=%s hit unexpected error target=%s error=%s", phase, self.normalized_target, exc)
            return _build_result(
                self.normalized_target,
                status="FAILED",
                result_class="FAILED",
                reason_code="UNKNOWN_PROCESS_FAILURE",
                reason="Unknown",
                raw_summary="",
                error=f"Nmap scan failed: {exc}",
                parse_status="error",
                nmap_installed=self.nmap_installed,
                scan_duration_seconds=round(time.perf_counter() - self.started_at, 3),
                command_args=process_args,
                scope_mode=self.scope_mode,
                authorization_confirmed=self.confirm_authorized,
                additional={
                    "executable": executable,
                    "process_return_code": None,
                    "process_timed_out": False,
                    "started_at_utc": started_at_utc,
                    "ended_at_utc": _utc_now(),
                    "configured_timeout_seconds": timeout_seconds,
                    "process_duration_seconds": round(time.perf_counter() - process_start, 3),
                    "hostname": self.normalized_target,
                    "resolved_ip_addresses": self.resolution["resolved"],
                    "selected_ip_address": self.selected_ip,
                    "scope_validation": self.scope_validation,
                },
            )

        if completed.returncode != 0:
            logger.info("Nmap phase=%s failed with exit code target=%s exit_code=%s", phase, self.normalized_target, completed.returncode)
            stderr = getattr(completed, "stderr", "") or ""
            stdout = getattr(completed, "stdout", "") or ""
            parsed = _parse_nmap_xml(stdout, self.normalized_target, self.selected_ip)
            has_observations = bool(parsed.get("ports"))
            failure_classification = _classify_error(stderr)
            parsed_failure_code = str(parsed.get("reason_code") or "")
            if failure_classification["reason_code"] != "UNKNOWN":
                failure_code = failure_classification["reason_code"]
                failure_reason = failure_classification["reason"]
            elif parsed_failure_code not in {"SUCCESS", "NO_OPEN_PORTS", "EMPTY_OUTPUT", ""}:
                failure_code = parsed_failure_code
                failure_reason = str(parsed.get("reason") or "Nmap Process Failure")
            else:
                failure_code = "NMAP_PROCESS_FAILURE"
                failure_reason = "Nmap Process Failure"
            failure_status = (
                "PARTIAL" if has_observations
                else "TIMED_OUT" if failure_code in {"TIMEOUT", "NMAP_INTERNAL_TIMEOUT"}
                else "FAILED"
            )
            return _build_result(
                self.normalized_target,
                status=failure_status,
                result_class="PARTIAL" if has_observations else ("TIMEOUT" if failure_status == "TIMED_OUT" else "FAILED"),
                reason_code="PARTIAL_NONZERO_EXIT" if has_observations else failure_code,
                reason="Partial Observations" if has_observations else failure_reason,
                raw_summary="Nmap exited nonzero but retained recoverable observations." if has_observations else f"Nmap scan failed with exit code {completed.returncode}.",
                error=None if has_observations else f"Nmap scan failed with exit code {completed.returncode}.",
                parse_status="partial" if has_observations else parsed.get("parse_status", "error"),
                nmap_installed=True,
                scan_duration_seconds=round(time.perf_counter() - self.started_at, 3),
                command_args=process_args,
                scope_mode=self.scope_mode,
                authorization_confirmed=self.confirm_authorized,
                ports=parsed.get("ports") or [],
                additional={
                    "executable": executable,
                    "nmap_version": self.nmap_version,
                    "started_at_utc": started_at_utc,
                    "ended_at_utc": _utc_now(),
                    "configured_timeout_seconds": timeout_seconds,
                    "process_duration_seconds": round(time.perf_counter() - process_start, 3),
                    "process_timed_out": False,
                    "timeout_reason": None,
                    "process_return_code": completed.returncode,
                    "termination_succeeded": True,
                    "stdout": stdout,
                    "stderr": stderr,
                    "xml_output": stdout,
                    "xml_complete": parsed.get("xml_complete", False),
                    "xml_parse_status": parsed.get("parse_status"),
                    "parsed_hosts": parsed.get("parsed_hosts", 0),
                    "parsed_ports": len(parsed.get("ports") or []),
                    "source_ips": parsed.get("source_ips") or [],
                    "hostname": self.normalized_target,
                    "resolved_ip_addresses": self.resolution["resolved"],
                    "selected_ip_address": self.selected_ip,
                    "scope_validation": self.scope_validation,
                    "authorization_decision": "confirmed" if self.confirm_authorized else "rejected",
                    "target_matches_selected_ip": bool(
                        self.selected_ip
                        and self.selected_ip in (parsed.get("source_ips") or [])
                    ),
                    "process_failure_reason_code": failure_code,
                    "process_retries": 0,
                },
            )

        parsed_result = _parse_nmap_xml(completed.stdout, self.normalized_target, self.selected_ip)
        parsed_result["nmap_installed"] = True
        parsed_result["scan_duration_seconds"] = round(time.perf_counter() - self.started_at, 3)
        parsed_result["command_args"] = process_args
        parsed_result["origin_server_evidence"] = False
        parsed_result["scope_mode"] = self.scope_mode
        parsed_result["authorization_confirmed"] = self.confirm_authorized
        parsed_result["executable"] = executable
        parsed_result["nmap_version"] = self.nmap_version
        parsed_result["started_at_utc"] = started_at_utc
        parsed_result["ended_at_utc"] = _utc_now()
        parsed_result["configured_timeout_seconds"] = timeout_seconds
        parsed_result["process_duration_seconds"] = round(time.perf_counter() - process_start, 3)
        parsed_result["process_timed_out"] = False
        parsed_result["timeout_reason"] = "nmap_internal_host_timeout" if parsed_result.get("internal_host_timeout") else None
        parsed_result["process_return_code"] = completed.returncode
        parsed_result["termination_succeeded"] = True
        parsed_result["stdout"] = getattr(completed, "stdout", "") or ""
        parsed_result["stderr"] = getattr(completed, "stderr", "") or ""
        parsed_result["xml_output"] = getattr(completed, "stdout", "") or ""
        parsed_result["hostname"] = self.normalized_target
        parsed_result["resolved_ip_addresses"] = self.resolution["resolved"]
        parsed_result["selected_ip_address"] = self.selected_ip
        parsed_result["scope_validation"] = self.scope_validation
        parsed_result["authorization_decision"] = "confirmed" if self.confirm_authorized else "rejected"
        parsed_result["target_matches_selected_ip"] = bool(
            self.selected_ip
            and self.selected_ip in (parsed_result.get("source_ips") or [])
        )
        parsed_result["process_retries"] = 0
        parsed_result["edge_observation_warning"] = "Nmap observations describe the selected externally visible IP/edge endpoint, not the hidden origin."
        parsed_result["scan_profile"] = _profile_configuration(self.config)["profile"]
        parsed_result["nmap_profile"] = parsed_result["scan_profile"]
        return parsed_result

    def run(self) -> Dict[str, Any]:
        try:
            if isinstance(self.target, str):
                parsed_target = urlparse(self.target)
                if parsed_target.scheme and parsed_target.netloc:
                    self.explicit_target_port = parsed_target.port
            self.normalized_target = _normalize_target(self.target)
        except ValueError as exc:
            logger.info("Nmap target validation failed target=%s error=%s", self.target, exc)
            return self._finalize_result(
                _build_result(
                    str(self.target or ""),
                    status="SKIPPED",
                    result_class="SKIPPED",
                    reason_code="INVALID_TARGET",
                    reason="Invalid Target",
                    raw_summary="Nmap skipped because the target input is invalid.",
                    error="Nmap skipped because the target input is invalid.",
                    parse_status="skipped",
                    nmap_installed=self.nmap_installed,
                    scan_duration_seconds=0.0,
                    command_args=[],
                    scope_mode=self.scope_mode,
                    authorization_confirmed=self.confirm_authorized,
                ),
                "phase0",
            )

        logger.info("Nmap target extracted target=%s", self.normalized_target)
        logger.info("Nmap binary found=%s", self.nmap_installed)

        if bool(self.config.get("local_validation_mode", False)):
            if not _is_loopback_ip(self.normalized_target):
                self.scope_validation = {
                    "status": "rejected",
                    "selected_ip": None,
                    "in_scope": False,
                    "reason": "Local Validation Mode accepts only 127.0.0.1 or ::1.",
                }
                return self._finalize_result(
                    _build_result(
                        self.normalized_target,
                        status="BLOCKED_BY_SCOPE",
                        result_class="BLOCKED_BY_SCOPE",
                        reason_code="LOCAL_VALIDATION_NON_LOOPBACK",
                        reason="Local Validation Target Rejected",
                        raw_summary="Local Validation Mode rejected a non-loopback target.",
                        error="Local Validation Mode accepts only 127.0.0.1 or ::1.",
                        parse_status="skipped",
                        nmap_installed=self.nmap_installed,
                        scan_duration_seconds=0.0,
                        command_args=[],
                        scope_mode="local_validation",
                        authorization_confirmed=self.confirm_authorized,
                        additional={"scope_validation": self.scope_validation},
                    ),
                    "phase0",
                )

        if not self.enabled:
            logger.info("Nmap scan skipped because module is disabled target=%s", self.normalized_target)
            return self._finalize_result(
                _build_result(
                    self.normalized_target,
                    status="SKIPPED",
                    result_class="SKIPPED",
                    reason_code="NMAP_DISABLED",
                    reason="Authorization Disabled",
                    raw_summary="Nmap skipped because Nmap is disabled.",
                    error="Nmap skipped because Nmap is disabled.",
                    parse_status="skipped",
                    nmap_installed=self.nmap_installed,
                    scan_duration_seconds=0.0,
                    command_args=[],
                    scope_mode=self.scope_mode,
                    authorization_confirmed=self.confirm_authorized,
                ),
                "phase0",
            )

        if not self.confirm_authorized:
            logger.info("Nmap scan skipped because authorization was not confirmed target=%s", self.normalized_target)
            return self._finalize_result(
                _build_result(
                    self.normalized_target,
                    status="BLOCKED_BY_AUTHORIZATION",
                    result_class="SKIPPED",
                    reason_code="AUTHORIZATION_DISABLED",
                    reason="Authorization Disabled",
                    raw_summary="Nmap skipped because authorization was not confirmed.",
                    error="Nmap skipped because authorization was not confirmed.",
                    parse_status="skipped",
                    nmap_installed=self.nmap_installed,
                    scan_duration_seconds=0.0,
                    command_args=[],
                    scope_mode=self.scope_mode,
                    authorization_confirmed=self.confirm_authorized,
                ),
                "phase0",
            )

        if self.enforce_scope and not _is_authorized_target(self.normalized_target, self.config):
            logger.info("Nmap scan skipped because target is outside authorized scope target=%s", self.normalized_target)
            return self._finalize_result(
                _build_result(
                    self.normalized_target,
                    status="BLOCKED_BY_SCOPE",
                    result_class="BLOCKED_BY_SCOPE",
                    reason_code="OUT_OF_SCOPE",
                    reason="Out of Scope",
                    raw_summary="Nmap scan skipped because the target is outside the configured authorized scope.",
                    error="Nmap scan skipped because the target is outside the configured authorized scope.",
                    parse_status="skipped",
                    nmap_installed=self.nmap_installed,
                    scan_duration_seconds=0.0,
                    command_args=[],
                    scope_mode=self.scope_mode,
                    authorization_confirmed=self.confirm_authorized,
                ),
                "phase0",
            )

        if not self.nmap_installed:
            logger.info("Nmap scan skipped because binary is not installed target=%s", self.normalized_target)
            return self._finalize_result(
                _build_result(
                    self.normalized_target,
                    status="NOT_INSTALLED",
                    result_class="SKIPPED",
                    reason_code="NMAP_NOT_INSTALLED",
                    reason="Nmap Not Installed",
                    raw_summary="Nmap skipped because Nmap is not installed.",
                    error="Nmap skipped because Nmap is not installed.",
                    parse_status="skipped",
                    nmap_installed=False,
                    scan_duration_seconds=0.0,
                    command_args=[],
                    scope_mode=self.scope_mode,
                    authorization_confirmed=self.confirm_authorized,
                ),
                "phase0",
            )

        if bool(self.config.get("discover_nmap_version", False)):
            self.nmap_version = _discover_nmap_version(self.executable)

        self.resolution = _resolve_target_addresses(self.normalized_target)
        resolved = self.resolution["resolved"]
        if resolved:
            selected = resolved[0]
            if bool(self.config.get("local_validation_mode", False)):
                if _is_loopback_ip(self.normalized_target):
                    selected = self.normalized_target
                else:
                    selected = None
            if self.enforce_scope:
                selected = next(
                    (address for address in resolved if _is_authorized_ip(address, self.config)),
                    None,
                )
            if selected:
                self.selected_ip = selected
                self.scope_validation = {
                    "status": "validated",
                    "selected_ip": selected,
                    "in_scope": True,
                    "reason": "Selected resolved address is in the declared target scope.",
                }
            else:
                self.scope_validation = {
                    "status": "rejected",
                    "selected_ip": None,
                    "in_scope": False,
                    "reason": "No resolved address is within the declared authorized scope.",
                }
                return self._finalize_result(
                    _build_result(
                        self.normalized_target,
                        status="BLOCKED_BY_SCOPE",
                        result_class="BLOCKED_BY_SCOPE",
                        reason_code="RESOLVED_ADDRESS_OUT_OF_SCOPE",
                        reason="Resolved Address Out of Scope",
                        raw_summary="No resolved address was within the declared authorized scope.",
                        error="No resolved address was within the declared authorized scope.",
                        parse_status="skipped",
                        nmap_installed=self.nmap_installed,
                        scan_duration_seconds=0.0,
                        command_args=[],
                        scope_mode=self.scope_mode,
                        authorization_confirmed=self.confirm_authorized,
                        additional={
                            "hostname": self.normalized_target,
                            "resolved_ip_addresses": resolved,
                            "selected_ip_address": None,
                            "scope_validation": self.scope_validation,
                        },
                    ),
                    "phase0",
                )
        else:
            self.scope_validation = {
                "status": "dns_unresolved",
                "selected_ip": None,
                "in_scope": None,
                "reason": self.resolution.get("error") or "No resolved IP addresses were available.",
            }
            return self._finalize_result(
                _build_result(
                    self.normalized_target,
                    status="FAILED",
                    result_class="FAILED",
                    reason_code="DNS_FAILURE",
                    reason="DNS Failure",
                    raw_summary="Nmap was not started because the target hostname could not be resolved.",
                    error="Target hostname DNS resolution failed.",
                    parse_status="error",
                    nmap_installed=self.nmap_installed,
                    scan_duration_seconds=round(time.perf_counter() - self.started_at, 3),
                    command_args=[],
                    scope_mode=self.scope_mode,
                    authorization_confirmed=self.confirm_authorized,
                    additional={
                        "hostname": self.normalized_target,
                        "resolved_ip_addresses": [],
                        "dns_observation": self.resolution,
                        "a_addresses": self.resolution.get("a_addresses", []),
                        "aaaa_addresses": self.resolution.get("aaaa_addresses", []),
                        "multiple_resolved_addresses": False,
                        "selected_ip_address": None,
                        "scope_validation": self.scope_validation,
                    },
                ),
                "phase0",
            )

        return self._run_bounded_scan()

    def _run_bounded_scan(self) -> Dict[str, Any]:
        if not _NMAP_SCAN_SEMAPHORE.acquire(blocking=False):
            busy_result = self._apply_scan_context(
                _build_result(
                    self.normalized_target,
                    status="SKIPPED",
                    result_class="SKIPPED",
                    reason_code="SCAN_ALREADY_RUNNING",
                    reason="Nmap Scan Already Running",
                    raw_summary=(
                        "Nmap was not started because another scan is already "
                        "running in this application process."
                    ),
                    error=(
                        "Nmap was not started because another scan is already "
                        "running in this application process."
                    ),
                    parse_status="skipped",
                    nmap_installed=self.nmap_installed,
                    scan_duration_seconds=round(time.perf_counter() - self.started_at, 3),
                    command_args=[],
                    scope_mode=self.scope_mode,
                    authorization_confirmed=self.confirm_authorized,
                )
            )
            return self._finalize_result(busy_result, "phase0")

        try:
            return self._run_scan_phases()
        finally:
            _NMAP_SCAN_SEMAPHORE.release()

    def _run_scan_phases(self) -> Dict[str, Any]:
        phase2_result = self._apply_scan_context(self._execute_phase("phase2"))
        attempts = [self._attempt_record("phase2", phase2_result)]
        if phase2_result.get("result_class") == "SUCCESS":
            return self._finalize_with_target_port(
                phase2_result, "phase2", attempts
            )
        retry_count = _coerce_int(self.config.get("nmap_retry_count", DEFAULT_CONFIG["nmap_retry_count"]), 1)
        retry_count = max(0, min(retry_count, 1))
        retryable_codes = {
            "TIMEOUT",
            "NMAP_INTERNAL_TIMEOUT",
            "NMAP_PROCESS_FAILURE",
            "UNKNOWN_PROCESS_FAILURE",
        }
        if (
            phase2_result.get("reason_code") in retryable_codes
            and retry_count > 0
        ):
            logger.info("Nmap phase2 timed out or failed; retrying once with standard bounded profile target=%s", self.normalized_target)
            retry_profile = dict(self.config)
            retry_profile["nmap_profile"] = "standard"
            self.config = retry_profile
            phase3_result = self._apply_scan_context(self._execute_phase("phase3"))
            attempts.append(self._attempt_record("phase3", phase3_result))
            retry_reason = "One bounded retry after application timeout or process failure."
            return self._finalize_with_target_port(
                phase3_result,
                "phase3",
                attempts,
                retry_performed=True,
                retry_reason=retry_reason,
            )
        return self._finalize_with_target_port(
            phase2_result, "phase2", attempts
        )

    def _target_port_is_covered(self, result: Dict[str, Any]) -> bool:
        port = self.explicit_target_port
        if port is None:
            return True

        if bool(self.config.get("local_validation_mode", False)):
            configured_ports = self.config.get("local_validation_ports") or []
            if port in [_coerce_int(item, 0) for item in configured_ports]:
                return True

        profile = _profile_configuration(self.config)
        if profile["top_ports"] >= 65535:
            return True

        return any(
            str(item.get("protocol") or "").lower() == "tcp"
            and _coerce_int(item.get("port"), 0) == port
            for item in result.get("ports") or []
        )

    def _finalize_with_target_port(
        self,
        result: Dict[str, Any],
        phase: str,
        attempts: List[Dict[str, Any]],
        retry_performed: bool = False,
        retry_reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        if self.explicit_target_port is None:
            return self._finalize_result(
                result,
                phase,
                retry_performed=retry_performed,
                retry_reason=retry_reason,
                attempts=attempts,
            )

        port = self.explicit_target_port
        result["target_url_port"] = port
        if self._target_port_is_covered(result):
            result["target_url_port_scan"] = {
                "status": "included_in_profile",
                "protocol": "tcp",
                "port": port,
                "state": next(
                    (
                        item.get("state")
                        for item in result.get("ports") or []
                        if str(item.get("protocol") or "").lower() == "tcp"
                        and _coerce_int(item.get("port"), 0) == port
                    ),
                    "covered_by_profile",
                ),
            }
            return self._finalize_result(
                result,
                phase,
                retry_performed=retry_performed,
                retry_reason=retry_reason,
                attempts=attempts,
            )

        if result.get("result_class") not in {"SUCCESS", "PARTIAL"}:
            result["target_url_port_scan"] = {
                "status": "not_run",
                "protocol": "tcp",
                "port": port,
                "reason": "The selected profile did not produce usable host evidence.",
            }
            return self._finalize_result(
                result,
                phase,
                retry_performed=retry_performed,
                retry_reason=retry_reason,
                attempts=attempts,
            )

        port_result = self._apply_scan_context(self._execute_phase("url_port"))
        attempts.append(self._attempt_record("url_port", port_result))
        result["target_url_port_scan"] = {
            "status": port_result.get("status"),
            "result_class": port_result.get("result_class"),
            "reason_code": port_result.get("reason_code"),
            "protocol": "tcp",
            "port": port,
            "scan_coverage": f"TCP port {port}",
            "state": next(
                (
                    item.get("state")
                    for item in port_result.get("ports") or []
                    if str(item.get("protocol") or "").lower() == "tcp"
                    and _coerce_int(item.get("port"), 0) == port
                ),
                "unknown",
            ),
            "command_args": list(port_result.get("command_args") or []),
            "xml_output": _sanitize_sensitive_text(
                port_result.get("xml_output") or ""
            ),
            "xml_complete": port_result.get("xml_complete", False),
            "target_identity_status": port_result.get("target_identity_status"),
        }

        if port_result.get("result_class") in {"SUCCESS", "PARTIAL"}:
            observed_keys = {
                (
                    str(item.get("protocol") or "").lower(),
                    _coerce_int(item.get("port"), 0),
                )
                for item in result.get("ports") or []
            }
            for item in port_result.get("ports") or []:
                marker = (
                    str(item.get("protocol") or "").lower(),
                    _coerce_int(item.get("port"), 0),
                )
                if marker not in observed_keys:
                    result.setdefault("ports", []).append(item)
                    observed_keys.add(marker)
            result["parsed_ports"] = len(result.get("ports") or [])
            result["open_port_count"] = _coerce_int(
                result.get("open_port_count"), 0
            ) + _coerce_int(port_result.get("open_port_count"), 0)
            result["ambiguous_port_count"] = max(
                _coerce_int(result.get("ambiguous_port_count"), 0),
                _coerce_int(port_result.get("ambiguous_port_count"), 0),
            )
            result["scan_duration_seconds"] = port_result.get(
                "scan_duration_seconds",
                result.get("scan_duration_seconds"),
            )
            if (
                port_result.get("result_class") == "PARTIAL"
                or result.get("result_class") == "PARTIAL"
            ):
                result["status"] = "PARTIAL"
                result["result_class"] = "PARTIAL"
                result["reason_code"] = (
                    "URL_PORT_SCAN_PARTIAL"
                    if port_result.get("result_class") == "PARTIAL"
                    else "PROFILE_AND_URL_PORT_PARTIAL"
                )
                result["reason"] = "URL Port Scan Partial"
                result["raw_summary"] = (
                    f"The selected profile completed, but TCP port {port} "
                    + (
                        "returned a partial or filtered result."
                        if port_result.get("result_class") == "PARTIAL"
                        else "was collected while the selected profile remained partial."
                    )
                )
                result["error"] = result.get("error") or result["raw_summary"]
            elif result["open_port_count"]:
                result["status"] = "COMPLETED_WITH_OPEN_PORTS"
                result["result_class"] = "SUCCESS"
                result["reason_code"] = "SUCCESS"
                result["reason"] = result["status"]
                result["raw_summary"] = (
                    f"The selected profile and explicit TCP port {port} "
                    "completed with open-port evidence."
                )
                result["error"] = None
            else:
                result["status"] = "COMPLETED_NO_OPEN_PORTS"
                result["result_class"] = "SUCCESS"
                result["reason_code"] = "NO_OPEN_PORTS"
                result["reason"] = result["status"]
                result["raw_summary"] = (
                    f"The selected profile and explicit TCP port {port} "
                    "completed with no open ports."
                )
                result["error"] = None
        else:
            result["status"] = "PARTIAL"
            result["result_class"] = "PARTIAL"
            result["reason_code"] = "URL_PORT_SCAN_FAILED"
            result["reason"] = "URL Port Scan Failed"
            result["raw_summary"] = (
                f"The selected profile completed, but the explicit TCP port "
                f"{port} scan did not complete successfully."
            )
            result["error"] = result["raw_summary"]

        return self._finalize_result(
            result,
            phase,
            retry_performed=retry_performed,
            retry_reason=retry_reason,
            attempts=attempts,
        )


def run_nmap_recon(target: Any, enabled: bool = False, confirm_authorized: bool = False, config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    orchestrator = AdaptiveScanOrchestrator(target, enabled, confirm_authorized, config)
    return orchestrator.run()


def evaluate_nmap_conflicts(passive_evidence: Optional[Dict[str, Any]] = None, nmap_evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    passive_evidence = passive_evidence or {}
    nmap_evidence = nmap_evidence or {}
    edge_infrastructure = _detect_edge_infrastructure(passive_evidence)

    passive_text = " ".join(
        [
            str(passive_evidence.get("server_header") or ""),
            str(passive_evidence.get("banner") or ""),
            str(passive_evidence.get("technologies") or ""),
            str(passive_evidence.get("technology") or ""),
            str(passive_evidence.get("technology_guess") or ""),
        ]
    ).lower()

    nmap_ports = nmap_evidence.get("ports") or []
    nmap_services = []
    for item in nmap_ports:
        service = str(item.get("service") or "").lower()
        product = str(item.get("product") or "").lower()
        if service:
            nmap_services.append(service)
        if product:
            nmap_services.append(product)

    conflict_detected = False
    status = "no_conflict"
    if edge_infrastructure:
        return {
            "conflict_detected": False,
            "status": "edge_infrastructure",
            "note": "CDN/WAF edge infrastructure evidence, not origin server evidence.",
            "edge_infrastructure_detected": True,
            "origin_server_evidence": False,
        }
    if passive_text and nmap_services:
        passive_tokens = set(re.findall(r"[a-z0-9]+", passive_text))
        nmap_tokens = set(re.findall(r"[a-z0-9]+", " ".join(nmap_services)))
        overlap = passive_tokens & nmap_tokens
        if overlap:
            status = "consistent"
        else:
            conflict_detected = True
            status = "manual_review_recommended"

    return {
        "conflict_detected": conflict_detected,
        "status": status,
        "note": "Nmap observations describe the selected external IP and do not establish origin-server identity or exploitability.",
        "edge_infrastructure_detected": False,
        "origin_server_evidence": False,
    }


def enhance_evidence_with_nmap(passive_evidence: Optional[Dict[str, Any]] = None, nmap_evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    passive_evidence = passive_evidence or {}
    nmap_evidence = nmap_evidence or {}
    enhanced = dict(passive_evidence)
    if str(nmap_evidence.get("status") or "").upper() in {"COMPLETED_WITH_OPEN_PORTS", "COMPLETED_NO_OPEN_PORTS", "success", "SUCCESS"}:
        enhanced["nmap_evidence"] = nmap_evidence
        enhanced["nmap_conflict_report"] = evaluate_nmap_conflicts(passive_evidence, nmap_evidence)
        enhanced["evidence_sources"] = list(dict.fromkeys((passive_evidence.get("evidence_sources") or []) + ["nmap"]))
    else:
        enhanced["nmap_evidence"] = nmap_evidence
        enhanced["nmap_conflict_report"] = evaluate_nmap_conflicts(passive_evidence, nmap_evidence)
        enhanced["evidence_sources"] = list(dict.fromkeys((passive_evidence.get("evidence_sources") or []) + (["nmap"] if nmap_evidence.get("status") != "skipped" else [])))
    return enhanced
