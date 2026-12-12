#![forbid(unsafe_code)]
//! rfc 6455 websocket frame parsing for the recording proxy. the proxy relays
//! the bytes unchanged and only reads them to record the text and binary
//! messages of a stream.

/// text and binary data opcodes; control frames are never recorded.
pub const OP_CONTINUATION: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// a reserved opcode or a control frame that is fragmented or too long.
    Protocol,
    /// a client frame must be masked and a server frame must not be.
    Masking,
}

/// reads one frame. `Ok(None)` means the bytes so far are incomplete.
/// `masked_side` tells whether the sender is required to mask.
pub fn parse_frame(bytes: &[u8], masked_side: bool) -> Result<Option<(Frame, usize)>, FrameError> {
    if bytes.len() < 2 {
        return Ok(None);
    }
    let fin = bytes[0] & 0x80 != 0;
    if bytes[0] & 0x70 != 0 {
        return Err(FrameError::Protocol);
    }
    let opcode = bytes[0] & 0x0f;
    if !matches!(
        opcode,
        OP_CONTINUATION | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG
    ) {
        return Err(FrameError::Protocol);
    }
    let masked = bytes[1] & 0x80 != 0;
    if masked != masked_side {
        return Err(FrameError::Masking);
    }
    let control = opcode >= 0x8;
    let mut length = u64::from(bytes[1] & 0x7f);
    let mut offset = 2;
    match length {
        126 => {
            let Some(extended) = bytes.get(offset..offset + 2) else {
                return Ok(None);
            };
            length = u64::from(u16::from_be_bytes([extended[0], extended[1]]));
            offset += 2;
        }
        127 => {
            let Some(extended) = bytes.get(offset..offset + 8) else {
                return Ok(None);
            };
            let mut octets = [0_u8; 8];
            octets.copy_from_slice(extended);
            length = u64::from_be_bytes(octets);
            if length & (1 << 63) != 0 {
                return Err(FrameError::Protocol);
            }
            offset += 8;
        }
        _ => {}
    }
    if control && (!fin || length > 125) {
        return Err(FrameError::Protocol);
    }
    let mask = if masked {
        let Some(mask) = bytes.get(offset..offset + 4) else {
            return Ok(None);
        };
        offset += 4;
        Some([mask[0], mask[1], mask[2], mask[3]])
    } else {
        None
    };
    let Some(payload) = bytes.get(offset..offset + length as usize) else {
        return Ok(None);
    };
    let mut payload = payload.to_vec();
    if let Some(mask) = mask {
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok(Some((
        Frame {
            fin,
            opcode,
            payload,
        },
        offset + length as usize,
    )))
}

/// one complete data message, reassembled from its fragments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub binary: bool,
    pub payload: Vec<u8>,
}

/// accumulates frames into messages; control frames pass without a message.
#[derive(Default)]
pub struct Assembler {
    binary: Option<bool>,
    payload: Vec<u8>,
}

impl Assembler {
    pub fn push(&mut self, frame: &Frame) -> Result<Option<Message>, FrameError> {
        match frame.opcode {
            OP_PING | OP_PONG | OP_CLOSE => Ok(None),
            OP_TEXT | OP_BINARY => {
                if self.binary.is_some() {
                    return Err(FrameError::Protocol);
                }
                self.binary = Some(frame.opcode == OP_BINARY);
                self.payload.clear();
                self.payload.extend_from_slice(&frame.payload);
                self.finish(frame)
            }
            _ => {
                if self.binary.is_none() {
                    return Err(FrameError::Protocol);
                }
                self.payload.extend_from_slice(&frame.payload);
                self.finish(frame)
            }
        }
    }

    fn finish(&mut self, frame: &Frame) -> Result<Option<Message>, FrameError> {
        if !frame.fin {
            return Ok(None);
        }
        let binary = self.binary.take().ok_or(FrameError::Protocol)?;
        Ok(Some(Message {
            binary,
            payload: std::mem::take(&mut self.payload),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![(if fin { 0x80 } else { 0 }) | opcode];
        let mask = [0x11, 0x22, 0x33, 0x44];
        match payload.len() {
            length if length < 126 => bytes.push(0x80 | length as u8),
            length if length <= u16::MAX as usize => {
                bytes.push(0x80 | 126);
                bytes.extend_from_slice(&(length as u16).to_be_bytes());
            }
            length => {
                bytes.push(0x80 | 127);
                bytes.extend_from_slice(&(length as u64).to_be_bytes());
            }
        }
        bytes.extend_from_slice(&mask);
        bytes.extend(
            payload
                .iter()
                .enumerate()
                .map(|(index, byte)| byte ^ mask[index % 4]),
        );
        bytes
    }

    #[test]
    fn frames_decode_with_every_length_form_and_the_mask_rule() {
        let (frame, used) = parse_frame(&masked(OP_TEXT, true, b"hello"), true)
            .unwrap()
            .unwrap();
        assert_eq!(
            (frame.fin, frame.opcode, frame.payload),
            (true, OP_TEXT, b"hello".to_vec())
        );
        assert_eq!(used, 11);
        // an incomplete frame asks for more bytes.
        let bytes = masked(OP_BINARY, true, &vec![7_u8; 300]);
        assert_eq!(parse_frame(&bytes[..9], true).unwrap(), None);
        let (frame, used) = parse_frame(&bytes, true).unwrap().unwrap();
        assert_eq!(
            (frame.opcode, frame.payload.len(), used),
            (OP_BINARY, 300, 308)
        );
        let mut long = vec![0x82, 127];
        long.extend_from_slice(&70_000_u64.to_be_bytes());
        long.extend(std::iter::repeat_n(9_u8, 70_000));
        let (frame, used) = parse_frame(&long, false).unwrap().unwrap();
        assert_eq!((frame.payload.len(), used), (70_000, 70_010));
        // the client must mask and the server must not.
        assert_eq!(
            parse_frame(&masked(OP_TEXT, true, b"x"), false),
            Err(FrameError::Masking)
        );
        assert_eq!(
            parse_frame(&[0x81, 1, b'x'], true),
            Err(FrameError::Masking)
        );
        // a fragmented or oversized control frame and a reserved opcode are refused.
        assert_eq!(
            parse_frame(&[0x09, 126, 0, 126], false),
            Err(FrameError::Protocol)
        );
        assert_eq!(parse_frame(&[0x03, 0], false), Err(FrameError::Protocol));
        assert_eq!(parse_frame(&[0x70, 0], false), Err(FrameError::Protocol));
    }

    #[test]
    fn fragments_are_reassembled_and_control_frames_pass() {
        let mut assembler = Assembler::default();
        let ping = Frame {
            fin: true,
            opcode: OP_PING,
            payload: b"beat".to_vec(),
        };
        assert_eq!(assembler.push(&ping).unwrap(), None);
        let first = parse_frame(&masked(OP_TEXT, false, b"frag"), true)
            .unwrap()
            .unwrap()
            .0;
        assert_eq!(assembler.push(&first).unwrap(), None);
        let last = parse_frame(&masked(OP_CONTINUATION, true, b"ment"), true)
            .unwrap()
            .unwrap()
            .0;
        let message = assembler.push(&last).unwrap().unwrap();
        assert_eq!(
            message,
            Message {
                binary: false,
                payload: b"fragment".to_vec()
            }
        );
        let binary = parse_frame(&masked(OP_BINARY, true, &[0xff, 0x00]), true)
            .unwrap()
            .unwrap()
            .0;
        assert!(assembler.push(&binary).unwrap().unwrap().binary);
        // a new data frame in the middle of a message is a protocol error.
        let open = parse_frame(&masked(OP_TEXT, false, b"a"), true)
            .unwrap()
            .unwrap()
            .0;
        assert_eq!(assembler.push(&open).unwrap(), None);
        let nested = parse_frame(&masked(OP_TEXT, true, b"b"), true)
            .unwrap()
            .unwrap()
            .0;
        assert_eq!(assembler.push(&nested), Err(FrameError::Protocol));
    }
}
