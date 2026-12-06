use crate::*;
pub(crate) fn check(verb: &str) -> Result<()> {
    if matches!(
        verb,
        "if" | "while"
            | "define"
            | "commands"
            | "python"
            | "end"
            | "else"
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
