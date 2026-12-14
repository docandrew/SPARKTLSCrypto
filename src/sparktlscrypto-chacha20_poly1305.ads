--  ChaCha20-Poly1305 AEAD (RFC 8439) — same shape as
--  SPARKNaCl.Secretbox.Create but uses SPARKTLSCrypto.Poly1305 (the
--  fast 64-bit-limb scalar Poly1305) instead of SPARKNaCl.MAC's
--  17-element schoolbook reference. Drops Onetimeauth's CPU share
--  in the TLS_CHACHA20_POLY1305_SHA256 path from 82% to ~10%.

with SPARKNaCl;       use SPARKNaCl;
with SPARKNaCl.Core;

package SPARKTLSCrypto.ChaCha20_Poly1305 with
   SPARK_Mode => On
is

   procedure Encrypt
     (C   :    out Byte_Seq;
      Tag :    out Bytes_16;
      M   : in     Byte_Seq;
      N   : in     Core.ChaCha20_IETF_Nonce;
      K   : in     Core.ChaCha20_Key;
      AAD : in     Byte_Seq)
   with Pre => M'First    = 0
               and C'First    = 0
               and AAD'First  = 0
               and M'Last     = C'Last
               and C'Last     < N32'Last
               and M'Last     < N32'Last
               and AAD'Last   < N32'Last
               and C'Length   = M'Length
               and I64 (C'Length) + I64 (AAD'Length) + 192 <= I64 (N32'Last);
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Encrypt, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  In-place variant: Buf holds the plaintext on entry and the ciphertext
   --  on return; Tag is the Poly1305 tag over AAD and the ciphertext. The
   --  same algorithm as Encrypt without the message copy, for callers that
   --  already hold the plaintext where the ciphertext must end up (the TLS
   --  record layer encrypts inside its output buffer). Encrypt is this plus
   --  the copy.
   procedure Encrypt_InPlace
     (Buf : in out Byte_Seq;
      Tag :    out Bytes_16;
      N   : in     Core.ChaCha20_IETF_Nonce;
      K   : in     Core.ChaCha20_Key;
      AAD : in     Byte_Seq)
   with Pre => Buf'First   = 0
               and AAD'First  = 0
               and Buf'Last   < N32'Last
               and AAD'Last   < N32'Last
               and I64 (Buf'Length) + I64 (AAD'Length) + 192 <= I64 (N32'Last);
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Encrypt_InPlace, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  RFC 8439 AEAD decrypt: verifies Poly1305 tag in constant time BEFORE
   --  decrypting ciphertext. On tag mismatch, Status is False and M is zeroed.
   procedure Decrypt
     (M      :    out Byte_Seq;
      Status :    out Boolean;
      Tag    : in     Bytes_16;
      C      : in     Byte_Seq;
      N      : in     Core.ChaCha20_IETF_Nonce;
      K      : in     Core.ChaCha20_Key;
      AAD    : in     Byte_Seq)
   with Pre  => M'First    = 0
                and C'First    = 0
                and AAD'First  = 0
                and M'Last     = C'Last
                and C'Last     < N32'Last
                and M'Last     < N32'Last
                and AAD'Last   < N32'Last
                and C'Length   = M'Length
                and I64 (C'Length) + I64 (AAD'Length) + 192 <= I64 (N32'Last),
        Post => (if not Status then (for all I in M'Range => M (I) = 0));
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Decrypt, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

end SPARKTLSCrypto.ChaCha20_Poly1305;
