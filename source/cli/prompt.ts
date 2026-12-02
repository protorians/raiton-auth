import {CAPABILITY_DEFINITIONS, type CapabilityId} from "../types.ts"

export type CapabilitySelectionMode = "init" | "add" | "remove" | "select"

export interface CapabilitySelectionRequest {
  mode: CapabilitySelectionMode
  /** Currently active capabilities. */
  active: CapabilityId[]
  message?: string
  /** Throws when the selection is invalid (missing dependency, etc.). */
  validate?: (selected: CapabilityId[]) => void
}

/**
 * Interactive prompts are only useful on a real terminal and must never block
 * CI, `--json`, or `--yes` runs.
 */
export function canPrompt(options: Record<string, any> = {}, force = false): boolean {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return false
  if (force) return true
  if (options.interactive === true) return true
  if (options.json || options.ci || options.yes) return false
  return true
}

function defaultMessage(mode: CapabilitySelectionMode): string {
  switch (mode) {
    case "add":
      return "Sélectionnez les capacités à ajouter (espace pour cocher, entrée pour valider)"
    case "remove":
      return "Sélectionnez les capacités à retirer (espace pour cocher, entrée pour valider)"
    default:
      return "Sélectionnez les capacités à activer (espace pour cocher, entrée pour valider)"
  }
}

/**
 * Run an inquirer checkbox prompt for capabilities.
 * Returns the selected canonical names, or `null` when the user cancels.
 * The prompt is deliberately lazy-imported so non-interactive commands do not
 * pay for inquirer (and so the package fails gracefully if it was pruned).
 */
export async function selectCapabilities(request: CapabilitySelectionRequest): Promise<CapabilityId[] | null> {
  let inquirer: any
  try {
    const imported: any = await import("inquirer")
    inquirer = imported.default ?? imported
  } catch {
    throw new Error("Le paquet `inquirer` est requis pour la sélection interactive. Installez-le avec `bun add inquirer`.")
  }

  const {mode, active} = request
  const choices = CAPABILITY_DEFINITIONS
    .filter(definition => definition.id !== "foundation")
    .filter(definition => mode === "add" ? !active.includes(definition.id) : mode === "remove" ? active.includes(definition.id) : true)
    .map(definition => ({
      name: `${definition.label} (${definition.id}) — ${definition.summary}`,
      short: definition.id,
      value: definition.id,
      checked: (mode === "init" || mode === "select") && active.includes(definition.id),
    }))

  if (!choices.length) return []

  while (true) {
    let answer: Record<string, any>
    try {
      answer = await inquirer.prompt([{
        type: "checkbox",
        name: "capabilities",
        message: request.message ?? defaultMessage(mode),
        pageSize: 10,
        loop: false,
        choices,
      }])
    } catch (error: any) {
      if (error?.name === "ExitPromptError" || String(error?.message ?? "").includes("User force closed")) return null
      throw error
    }

    const selected = (Array.isArray(answer.capabilities) ? answer.capabilities : []) as CapabilityId[]
    try {
      request.validate?.(selected)
      return selected
    } catch (error: any) {
      // Keep the session alive and ask again with the actionable error.
      process.stderr.write(`${error?.message ?? String(error)}\n`)
    }
  }
}
