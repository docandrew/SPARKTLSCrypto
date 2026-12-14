--  SPARKTLS ECDSA P-384 Signature Verification and Signing
--  Uses Fiat_P384 / P384.Point for curve arithmetic and Fiat_P384_Scalar
--  for group-order arithmetic (pure SPARK, Coq-verified field ops).

with SPARKNaCl;                 use SPARKNaCl;
with SPARKTLSCrypto.P384.Point;

package SPARKTLSCrypto.P384.ECDSA with
   SPARK_Mode => On
is
   function Initialized return Boolean is (True)
     with Ghost;

   function Verify
     (Hash : in Bytes_48;
      Qx   : in Byte_Seq;
      Qy   : in Byte_Seq;
      R    : in Byte_Seq;
      S    : in Byte_Seq) return Boolean
   with Pre => Qx'First = 0 and Qx'Length = 48
               and Qy'First = 0 and Qy'Length = 48
               and R'First = 0 and R'Length = 48
               and S'First = 0 and S'Length = 48;

   --  Blind: Point.Blind_Len fresh random bytes; the nonce multiply runs
   --  through Point.P384_Mulgen_Blinded (blinded scalar, randomised
   --  coordinates). OK = False, with zero R_Out and S_Out, if the nonce
   --  point fails the curve equation (a corrupted computation would
   --  otherwise become a wrong signature that can leak the key).
   procedure Sign
     (Hash  : in     Bytes_48;
      D     : in     Byte_Seq;
      K     : in     Byte_Seq;
      Blind : in     Byte_Seq;
      R_Out :    out Byte_Seq;
      S_Out :    out Byte_Seq;
      OK    :    out Boolean)
   with Pre  => D'First = 0 and D'Length = 48
                and K'First = 0 and K'Length = 48
                and Blind'First = 0 and Blind'Length = Point.Blind_Len
                and R_Out'First = 0 and R_Out'Length = 48
                and S_Out'First = 0 and S_Out'Length = 48,
        Post => (if not OK then
                   (for all I in R_Out'Range => R_Out (I) = 0)
                   and then (for all I in S_Out'Range => S_Out (I) = 0));
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Sign, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

   --  Compute public key Q = d * G. Returns uncompressed point (Qx, Qy).
   procedure Public_Key
     (D  : in     Byte_Seq;
      Qx :    out Byte_Seq;
      Qy :    out Byte_Seq)
   with Pre => D'First = 0 and D'Length = 48
               and Qx'First = 0 and Qx'Length = 48
               and Qy'First = 0 and Qy'Length = 48;
   pragma Warnings (GNATprove, Off, "pragma ""MACHINE_ATTRIBUTE"" ignored*");
   pragma Machine_Attribute (Public_Key, "strub", "internal");
   pragma Warnings (GNATprove, On, "pragma ""MACHINE_ATTRIBUTE"" ignored*");

end SPARKTLSCrypto.P384.ECDSA;
