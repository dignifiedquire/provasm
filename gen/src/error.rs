use std::{io, path::PathBuf};

use derive_more::{Display, Error};

pub(crate) type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Display, Error)]
pub(crate) enum Error {
    #[display("{}: {source}", path.display())]
    Io { path: PathBuf, source: io::Error },
    #[display("{file}:{line}: {message}")]
    Source {
        file: String,
        line: usize,
        message: String,
    },
    #[display("{context}: {message}")]
    Unsupported { context: String, message: String },
    #[display("{_0}")]
    Check(#[error(not(source))] String),
}

impl Error {
    pub(crate) fn unsupported(context: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Unsupported {
            context: context.into(),
            message: message.into(),
        }
    }
}

pub(crate) fn read(path: &std::path::Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })
}
