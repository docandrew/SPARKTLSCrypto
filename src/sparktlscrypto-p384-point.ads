--  SPARKTLS P-384 Point Arithmetic for ECDHE & ECDSA
--
--  Pure-SPARK Fiat_P384 implementation matching SPARKTLSCrypto.P256.Point:
--    * Secret-scalar generator multiplication: 6-bit Booth fixed-base table
--      (SPARKTLSCrypto.P384.Fixed_Base) with constant-time 32-entry scan and
--      scalar + projective-coordinate blinding.
--    * Secret-scalar variable-base multiplication: 4-bit fixed-window table
--      with constant-time 15-entry scan and scalar + coordinate blinding.
--    * Public-scalar verification (P384_Muladd): wNAF-5 + direct-indexed
--      fixed-base lookup.

with SPARKNaCl;                 use SPARKNaCl;
with SPARKTLSCrypto.BigNat64;
with SPARKTLSCrypto.P384.Field;

package SPARKTLSCrypto.P384.Point with
   SPARK_Mode => On
is
   --  Generate public key from private scalar:
   --  Computes [SK] * G and encodes as 97-byte uncompressed point (04 || X || Y).
   procedure P384_Mulgen
     (PK_Out : out Byte_Seq;
      SK     : in  Byte_Seq)
   with Pre => PK_Out'First = 0 and PK_Out'Length = 97
               and SK'First = 0 and SK'Length = 48
               and Field.Initialized;
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (P384_Mulgen, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  ECDHE shared secret:
   --  Computes x-coordinate of [SK] * Peer_PK.
   --  Peer_PK is 97-byte uncompressed point.
   --  Returns 48-byte x-coordinate in Secret, OK = True on success.
   procedure P384_ECDHE
     (Secret  :    out Bytes_48;
      OK      :    out Boolean;
      SK      : in     Byte_Seq;
      Peer_PK : in     Byte_Seq)
   with Pre => SK'First = 0 and SK'Length = 48
               and Peer_PK'First = 0 and Peer_PK'Length = 97
               and Field.Initialized;
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (P384_ECDHE, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  Public-key validation (SEC 1 3.2.2.1): x < p, y < p and
   --  y^2 = x^3 - 3x + b. All-ones when valid, all-zeros otherwise,
   --  computed without branching on the coordinates so ECDSA verify can
   --  fold it into a constant-time verdict. Rejects the encoding of the
   --  point at infinity as a side effect (0, 0 is not on the curve).
   function P384_Public_Key_Valid_Mask
     (Qx, Qy : Byte_Seq) return SPARKTLSCrypto.BigNat64.Word
   with Pre => Qx'Length = 48 and Qy'Length = 48 and Field.Initialized;

   --  Blinded forms for secret scalars: the P-384 counterpart of the
   --  P-256 entries in SPARKTLSCrypto.P256.Point. Blind is Blind_Len
   --  fresh random bytes from the caller's CSPRNG: bytes 0 .. 7 give r,
   --  and the scalar walked is k + r * n (448 bits); bytes 8 .. 55 give
   --  lambda, randomising projective coordinates (X lambda^2, Y lambda^3,
   --  Z lambda). A lambda that is zero or not below p is replaced by one.
   Blind_Len : constant := 56;

   procedure Scalar_Mul_Blinded
     (P_Pt  : in out Field.Jacobian;
      K     : in     Byte_Seq;
      Blind : in     Byte_Seq)
   with Pre => K'First = 0 and K'Length = 48
               and Blind'First = 0 and Blind'Length = Blind_Len
               and Field.Initialized;
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Scalar_Mul_Blinded, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   procedure P384_Mulgen_Blinded
     (PK_Out : out Byte_Seq;
      SK     : in  Byte_Seq;
      Blind  : in  Byte_Seq)
   with Pre => PK_Out'First = 0 and PK_Out'Length = 97
               and SK'First = 0 and SK'Length = 48
               and Blind'First = 0 and Blind'Length = Blind_Len
               and Field.Initialized;
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (P384_Mulgen_Blinded, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   procedure P384_ECDHE_Blinded
     (Secret  :    out Bytes_48;
      OK      :    out Boolean;
      SK      : in     Byte_Seq;
      Peer_PK : in     Byte_Seq;
      Blind   : in     Byte_Seq)
   with Pre => SK'First = 0 and SK'Length = 48
               and Peer_PK'First = 0 and Peer_PK'Length = 97
               and Blind'First = 0 and Blind'Length = Blind_Len
               and Field.Initialized;
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (P384_ECDHE_Blinded, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  Public-input combined multiply-add for ECDSA verification ONLY:
   --  Computes Out_X := x-coordinate of ([U2] * (Qx, Qy) + [U1] * G) and sets
   --  Valid_Mask to all-ones iff (Qx, Qy) is valid and the sum is not infinity
   --  (all-zeros otherwise), without branching on (Qx, Qy).
   --  NEVER call with secret scalars (uses wNAF-5 and direct table indexing).
   procedure P384_Muladd_Verify
     (Out_X      : out Byte_Seq;
      Valid_Mask : out SPARKTLSCrypto.BigNat64.Word;
      Qx         : in  Byte_Seq;
      Qy         : in  Byte_Seq;
      U1         : in  Byte_Seq;
      U2         : in  Byte_Seq)
   with Pre => Out_X'First = 0 and Out_X'Length = 48
               and Qx'First = 0 and Qx'Length = 48
               and Qy'First = 0 and Qy'Length = 48
               and U1'First = 0 and U1'Length = 48
               and U2'First = 0 and U2'Length = 48
               and Field.Initialized;

end SPARKTLSCrypto.P384.Point;
