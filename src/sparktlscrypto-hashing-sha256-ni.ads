--  SPARKTLS SHA-NI hardware acceleration helper (private child of SHA256).
--
--  Selected between src/arch/x86_64 and src/arch/portable at build time so
--  the portable SHA-256 implementation and streaming state machine stay in a
--  single shared SPARK-analyzed body.

private package SPARKTLSCrypto.Hashing.SHA256.NI with
   SPARK_Mode => On,
   Elaborate_Body
is
   function Has_SHA_NI return Boolean
   with Global => null;

   procedure Process_Block
     (S    : in out State_Array;
      Data : Byte_Seq;
      Pos  : N32)
   with Global => null, Always_Terminates,
        Pre => Has_SHA_NI
               and then Data'Last >= 63
               and then Data'First <= Pos
               and then Pos <= Data'Last - 63;

end SPARKTLSCrypto.Hashing.SHA256.NI;
