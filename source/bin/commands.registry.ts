import AuthCommand from "../commands/auth.command.ts"

/**
 * Fallback registry used by the standalone `raiton-auth` binary in packaged
 * builds where the command directory cannot be scanned. It lists the facade:
 * the facade registers every domain subcommand, exactly like the package
 * extension loaded by `bun raiton`.
 */
export const RaitonAuthCommandsRegistry = [AuthCommand]
export default RaitonAuthCommandsRegistry
