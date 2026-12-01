-- TEST_MAIL_ONLY: email uji kosong. Subject persis salah satu TEST_SUBJECTS
-- dan isi kosong atau hanya "test" (tanpa lampiran) -> skor +3.0
local TEST_SUBJECTS = {
  ["test"] = true, ["test 123"] = true, ["test email"] = true, ["test kirim"] = true,
  ["test kirim email"] = true, ["testing email"] = true,
  ["tes"] = true, ["tes kirim"] = true, ["kirim email"] = true,
}
local TEST_BODIES   = { [""] = true, ["test"] = true }

local function norm(s)
  if not s then return "" end
  s = tostring(s):lower()
  s = s:gsub("\194\160", " ")   -- nbsp
  s = s:gsub("%s+", " ")
  s = s:gsub("^ ", "")
  s = s:gsub(" $", "")
  return s
end

rspamd_config:register_symbol({
  name = "TEST_MAIL_ONLY",
  score = 3.0,
  group = "local",
  description = "Subject dan isi hanya test/kosong",
  callback = function(task)
    if not TEST_SUBJECTS[norm(task:get_subject())] then return false end
    for _, p in ipairs(task:get_parts() or {}) do
      if p:is_attachment() then return false end
    end
    local body = {}
    for _, tp in ipairs(task:get_text_parts() or {}) do
      local c = tp:get_content()
      if c then body[#body + 1] = tostring(c) end
    end
    -- multipart/alternative: plain + html berisi teks yang sama; cukup cek tiap bagian
    for _, b in ipairs(body) do
      if not TEST_BODIES[norm(b)] then return false end
    end
    return true
  end,
})
