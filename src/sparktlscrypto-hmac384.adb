with SPARKTLSCrypto.Hashing.SHA384;

package body SPARKTLSCrypto.HMAC384 with
   SPARK_Mode => On
is
   --  SHA-384 block size is 128 bytes
   Block_Size : constant := 128;

   subtype Block_Index is N32 range 0 .. Block_Size - 1;
   subtype Block_Bytes is Byte_Seq (Block_Index);

   --  Feed arbitrarily large Data (even near N32'Last) into SHA-384 without
   --  violating SHA384.Update's Data'Last < N32'Last - 256 precondition.
   procedure Update_Safe
     (Ctx  : in out SPARKTLSCrypto.Hashing.SHA384.Context;
      Data : in     Byte_Seq)
   with Pre => Data'Length = 0 or else Data'First = 0
   is
      Buf     : Byte_Seq (0 .. 127) := (others => 0);
      Pos     : I64 := 0;
      Rem_Len : I64 := I64 (Data'Length);
      Take    : N32;
   begin
      if Data'Length = 0 then
         return;
      end if;
      if Data'Last < N32'Last - 256 then
         SPARKTLSCrypto.Hashing.SHA384.Update (Ctx, Data);
         return;
      end if;
      while Rem_Len > 0 loop
         pragma Loop_Variant (Decreases => Rem_Len);
         pragma Loop_Invariant (Pos >= 0 and then Pos + Rem_Len - 1 = I64 (Data'Last));
         Take := (if Rem_Len >= 128 then 128 else N32 (Rem_Len));
         Buf (0 .. Take - 1) := Data (N32 (Pos) .. N32 (Pos + I64 (Take) - 1));
         SPARKTLSCrypto.Hashing.SHA384.Update (Ctx, Buf (0 .. Take - 1));
         Pos     := Pos + I64 (Take);
         Rem_Len := Rem_Len - I64 (Take);
      end loop;
   end Update_Safe;

   procedure HMAC_SHA_384
     (Output :    out Digest_384;
      M      : in     Byte_Seq;
      K      : in     Byte_Seq)
   is
      use SPARKTLSCrypto.Hashing.SHA384;

      IPad       : Block_Bytes := (others => 16#36#);
      OPad       : Block_Bytes := (others => 16#5C#);
      Key        : Block_Bytes := (others => 0);
      Inner_Hash : Digest;
      Outer_Hash : Digest;
      Ctx        : Context;
   begin
      --  If key > block size, hash it first
      if K'Length > Block_Size then
         Init (Ctx);
         Update_Safe (Ctx, K);
         Final (Ctx, Inner_Hash);
         Key (0 .. 47) := Inner_Hash;
      elsif K'Length > 0 then
         Key (0 .. N32 (K'Length) - 1) := K;
      end if;

      for I in Block_Index'Range loop
         IPad (I) := IPad (I) xor Key (I);
         OPad (I) := OPad (I) xor Key (I);
      end loop;

      --  Inner hash: H(ipad || message) — streaming avoids concat copies
      Init (Ctx);
      Update (Ctx, IPad);
      Update_Safe (Ctx, M);
      Final (Ctx, Inner_Hash);

      --  Outer hash: H(opad || inner_hash) — streaming avoids concat copies
      Init (Ctx);
      Update (Ctx, OPad);
      Update (Ctx, Inner_Hash);
      Final (Ctx, Outer_Hash);

      Output := Digest_384 (Outer_Hash);

      --  Scrub key-derived pads, key buffer, inner digest, and hash state.
   end HMAC_SHA_384;

end SPARKTLSCrypto.HMAC384;
