use crate::*;
pub(crate) fn check(verb: &str) -> Result<()> {
    if matches!(
        verb,
        "define"
            | "commands"
            | "python"
            | "source"
            | "document"
            | "shell"
    ) || verb.starts_with('$')
    {
        return Err(syntax(&format!(
            "GDB scripting ({verb:?}) is disabled. Use script_run with TypeScript."
        )));
    }
    Ok(())
}
