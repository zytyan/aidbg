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
            "GDB scripting ({verb:?}) is disabled. Use c_run with int main(void) and ordinary C control flow."
        )));
    }
    Ok(())
}
