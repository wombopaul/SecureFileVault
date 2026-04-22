using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi;
using SecureFileVault.Services;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

// ===== CONFIG =====

var jwtKey = builder.Configuration["Jwt:Key"];

builder.Services.AddSingleton<JwtService>();
builder.Services.AddSingleton<CryptoService>();
builder.Services.AddSingleton<FileStore>();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
.AddJwtBearer(opt =>
{
    opt.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey)),
        ValidateIssuer = false,
        ValidateAudience = false
    };
});
builder.Services.AddEndpointsApiExplorer();

builder.Services.AddSwaggerGen(options =>
{
    options.AddSecurityDefinition("bearer", new OpenApiSecurityScheme
    {
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        Description = "JWT Authorization header using the Bearer scheme."
    });

    options.AddSecurityRequirement(document => new OpenApiSecurityRequirement
    {
        [new OpenApiSecuritySchemeReference("bearer", document)] = []
    });
    //options.AddSecurityRequirement(new OpenApiSecurityRequirement
    //{
    //    {
    //        new OpenApiSecurityScheme
    //        {
    //            Reference = new OpenApiReference
    //            {
    //                Type = ReferenceType.SecurityScheme,
    //                Id = "Bearer"
    //            }
    //        },
    //        new string[] {}
    //    }
    //});
});

builder.Services.AddAuthorization();

var app = builder.Build();
app.UseSwagger();
app.UseSwaggerUI();
app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();


// ===== AUTH =====
app.MapPost("/auth/login", (LoginRequest req, JwtService jwt) =>
{
    if (req.Username != "admin" || req.Password != "password")
        return Results.Unauthorized();

    return Results.Ok(new { token = jwt.GenerateToken(req.Username) });
});


// ===== UPLOAD =====
app.MapPost("/files/upload", [Authorize] async (
    IFormFile file,
    CryptoService crypto,
    FileStore store) =>
{
    using var ms = new MemoryStream();
    await file.CopyToAsync(ms);

    var encrypted = crypto.Encrypt(ms.ToArray());
    var hmac = crypto.ComputeHmac(encrypted);

    var id = Guid.NewGuid().ToString();
    var path = $"storage/{id}.bin";

    Directory.CreateDirectory("storage");
    await File.WriteAllBytesAsync(path, encrypted);

    store.Save(id, path, hmac);

    return Results.Ok(new { fileId = id });
})
.Accepts<IFormFile>("multipart/form-data")
.DisableAntiforgery();


// ===== DOWNLOAD =====
app.MapGet("/files/{id}", [Authorize] async (
    string id,
    CryptoService crypto,
    FileStore store) =>
{
    var meta = store.Get(id);
    if (meta == null) return Results.NotFound();

    var bytes = await File.ReadAllBytesAsync(meta.Path);

    var newHmac = crypto.ComputeHmac(bytes);
    if (!crypto.VerifyHmac(meta.Hmac, newHmac))
        return Results.BadRequest("File integrity compromised");

    var decrypted = crypto.Decrypt(bytes);

    return Results.File(decrypted, "application/octet-stream", "download.bin");
});

app.Run();


// ================= DTOs =================
record LoginRequest(string Username, string Password);


// ================= STORE =================
class FileStore
{
    private Dictionary<string, FileMeta> db = new();

    public void Save(string id, string path, byte[] hmac)
        => db[id] = new FileMeta { Path = path, Hmac = hmac };

    public FileMeta? Get(string id)
        => db.ContainsKey(id) ? db[id] : null;
}

class FileMeta
{
    public string Path { get; set; }
    public byte[] Hmac { get; set; }
}