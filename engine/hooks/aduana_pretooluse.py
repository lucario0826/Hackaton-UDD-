#!/usr/bin/env python3
"""Hook PreToolUse de Claude Code: pregunta a la Aduana antes de que el agente use sus herramientas propias.

Bash, Write, Edit y WebFetch no pasan por el gateway MCP. Este hook las lleva a POST /v1/authorize, que usa la
misma policy, el mismo motor y la misma cadena de evidencia que las herramientas de la Aduana.

Solo biblioteca estandar: funciona con cualquier Python 3. Instalacion: engine/hooks/settings.example.json.

Variables de entorno:
  ADUANA_AGENT_TOKEN        token del agente (obligatorio; sin el, todo se niega)
  ADUANA_URL                por defecto http://127.0.0.1:8000
  ADUANA_HOOK_HTTP_TIMEOUT  segundos que se espera a la Aduana, por defecto 100. Debe ser mayor que
                            ADUANA_HOOK_APPROVAL_TIMEOUT del servidor (90) y menor que el timeout del hook (120).
  ADUANA_HOOK_ON_ALLOW      que responder cuando la Aduana permite:
                              allow        (por defecto) Claude Code ejecuta sin pedir confirmacion al usuario
                              passthrough  no opina: sigue el flujo de permisos normal de Claude Code
  ADUANA_HOOK_OTHER_TOOLS   herramientas que este hook no sabe traducir (Read, Grep, Agent...):
                              allow  (por defecto) no opina: sigue el flujo de permisos normal de Claude Code
                              deny   se niegan

FALLA CERRADO: si la Aduana no responde, tarda de mas, contesta algo que no se entiende o falta el token, la
accion se niega. Cualquier error inesperado de este script tambien termina en negacion.

Formato (https://code.claude.com/docs/en/hooks, PreToolUse): llega un JSON por stdin con tool_name, tool_input
y cwd; se responde por stdout, con exit 0, {"hookSpecificOutput": {"hookEventName": "PreToolUse",
"permissionDecision": "allow" | "deny", "permissionDecisionReason": "..."}}. Con "deny", Claude lee el motivo.
"""
import json
import os
import sys
import urllib.error
import urllib.request

UNAVAILABLE = "Aduana no disponible: acción bloqueada"
FILE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}


def answer(decision, reason):
    """Decision explicita en el formato oficial. El proceso termina aqui."""
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                             "permissionDecisionReason": reason}}, ensure_ascii=False))
    sys.exit(0)


def no_opinion():
    """Sin salida y exit 0: Claude Code sigue con su flujo de permisos normal."""
    sys.exit(0)


def resolve_path(path, cwd):
    """Ruta absoluta y sin symlinks, resuelta en la maquina del agente (la unica que conoce su cwd y sus enlaces)."""
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        path = os.path.join(cwd or os.getcwd(), path)
    return os.path.realpath(path)


def to_action(event):
    """Evento de Claude Code -> (tool, args) de la Aduana. None si este hook no gobierna esa herramienta."""
    name, inp, cwd = event.get("tool_name"), event.get("tool_input"), event.get("cwd") or ""
    if not isinstance(name, str) or not isinstance(inp, dict):
        raise ValueError("evento sin tool_name o tool_input")
    if name in ("Bash", "PowerShell"):
        args = {"command": inp["command"]}
        if cwd:
            args["cwd"] = cwd
        return "shell.exec", args
    if name in FILE_TOOLS:
        return "fs.write", {"path": resolve_path(inp[FILE_TOOLS[name]], cwd)}
    if name == "WebFetch":
        return "web.fetch", {"url": inp["url"]}
    return None


def ask_aduana(tool, args):
    token = os.environ.get("ADUANA_AGENT_TOKEN", "")
    if not token:
        answer("deny", UNAVAILABLE + " (falta ADUANA_AGENT_TOKEN).")
    base = os.environ.get("ADUANA_URL", "http://127.0.0.1:8000").rstrip("/")
    timeout = float(os.environ.get("ADUANA_HOOK_HTTP_TIMEOUT", "100"))
    req = urllib.request.Request(
        base + "/v1/authorize", method="POST",
        data=json.dumps({"tool": tool, "args": args, "wait": True}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # el token no viaja por un proxy del entorno
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        answer("deny", UNAVAILABLE + " (la Aduana respondió HTTP %d)." % exc.code)
    decision = body.get("decision") if isinstance(body, dict) else None
    if decision == "allow":
        if os.environ.get("ADUANA_HOOK_ON_ALLOW", "allow") == "passthrough":
            no_opinion()
        answer("allow", "Autorizado por la Aduana.")
    if decision == "deny" and isinstance(body.get("reason"), str):
        answer("deny", "Bloqueado por la Aduana: " + body["reason"] +
               " No reintentes la misma acción ni busques otra vía para lograr lo mismo: informa al usuario.")
    answer("deny", UNAVAILABLE + " (respuesta no reconocida).")


def main():
    event = json.loads(sys.stdin.read())
    if not isinstance(event, dict):
        raise ValueError("el evento no es un objeto")
    name = event.get("tool_name")
    if isinstance(name, str) and name.startswith("mcp__"):
        no_opinion()  # herramientas MCP: las gobierna el gateway de la Aduana (o el servidor MCP que las ofrece)
    action = to_action(event)
    if action is None:
        if os.environ.get("ADUANA_HOOK_OTHER_TOOLS", "allow") == "deny":
            answer("deny", "Bloqueado por la Aduana: la herramienta '%s' no está gobernada y la configuración "
                           "las niega (ADUANA_HOOK_OTHER_TOOLS=deny)." % name)
        no_opinion()
    ask_aduana(*action)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException as exc:  # noqa: BLE001 - cualquier fallo de este script niega; nunca deja pasar
        answer("deny", "%s (%s)." % (UNAVAILABLE, type(exc).__name__))
