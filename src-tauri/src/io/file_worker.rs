use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use crate::error::{Result, VaultError};

/// Reads the entire contents of a file into a byte vector.
///
/// This function uses a buffered reader to optimize system calls during
/// the read operation. It is suitable for small to medium-sized files.
///
/// # Arguments
///
/// * `path` - A reference to the path of the file to be read.
///
/// # Returns
///
/// A `Result` containing the file data as a `Vec<u8>`.
pub fn read_file<P: AsRef<Path>>(path: P) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(VaultError::Io)?;
    let mut reader = BufReader::new(file);
    let mut buffer = Vec::new();

    reader.read_to_end(&mut buffer).map_err(VaultError::Io)?;

    Ok(buffer)
}

/// Writes a slice of bytes to a file at the specified path.
///
/// If the file does not exist, it will be created. If it does exist,
/// its previous content will be completely truncated before writing.
/// Uses a buffered writer to optimize disk operations.
///
/// # Arguments
///
/// * `path` - A reference to the path where the file should be written.
/// * `data` - A slice of bytes representing the payload to write.
///
/// # Returns
///
/// A `Result` indicating the success or failure of the operation.
pub fn write_file<P: AsRef<Path>>(path: P, data: &[u8]) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(VaultError::Io)?;

    let mut writer = BufWriter::new(file);

    writer.write_all(data).map_err(VaultError::Io)?;
    
    // Explicitly flush the buffer to ensure all data is written to disk
    // before the file handle is closed.
    writer.flush().map_err(VaultError::Io)?;

    Ok(())
}