
const path = require("path");

require("dotenv").config({
    path: path.join(__dirname, ".env")
});

console.log("JWT_SECRET:", !!process.env.JWT_SECRET);
console.log("GOOGLE_CLIENT_ID:", !!process.env.GOOGLE_CLIENT_ID);

const fs = require("fs");
const crypto = require("crypto");

const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");

const { OAuth2Client } = require("google-auth-library");

const db = require("./db");

const app = express();

// ==============================
// BASIC CONFIGURATION
// ==============================

app.use(cors({
    origin: [
        "http://localhost:5173",
        "https://misermarket.store",
        "https://www.misermarket.store"
    ],
    credentials: true
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ==============================
// UPLOADS CONFIGURATION
// ==============================

const uploadsDirectory = path.join(
    __dirname,
    "uploads",
    "listings"
);

fs.mkdirSync(uploadsDirectory, { recursive: true });

app.use(
    "/uploads",
    express.static(path.join(__dirname, "uploads"))
);

// ==============================
// GOOGLE AUTHENTICATION
// ==============================

const googleClient = new OAuth2Client(
    process.env.GOOGLE_CLIENT_ID
);

// ==============================
// MULTER CONFIGURATION
// ==============================

const storage = multer.diskStorage({

    destination: (req, file, callback) => {
        callback(null, uploadsDirectory);
    },

    filename: (req, file, callback) => {
        const extension = path.extname(
            file.originalname
        ).toLowerCase();

        const uniqueName =
            `${Date.now()}-${crypto.randomUUID()}${extension}`;

        callback(null, uniqueName);
    }

});

const allowedMimeTypes = [
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "video/mp4",
    "video/webm",
    "video/quicktime"
];

const upload = multer({

    storage,

    limits: {
        fileSize: 50 * 1024 * 1024,
        files: 10
    },

    fileFilter: (req, file, callback) => {

        if (allowedMimeTypes.includes(file.mimetype)) {
            return callback(null, true);
        }

        callback(
            new Error(
                "Only JPG, PNG, WEBP, GIF, MP4 and WEBM files are allowed!"
            )
        );

    }

});

// ==============================
// HELPER FUNCTIONS
// ==============================

const deleteUploadedFiles = (files = []) => {

    files.forEach(file => {

        fs.unlink(file.path, error => {

            if (error && error.code !== "ENOENT") {
                console.error(
                    "File deletion error:",
                    error.message
                );
            }

        });

    });

};

const deleteListingMediaFiles = (media = []) => {

    media.forEach(item => {

        const filename = path.basename(item.file_path);

        const filePath = path.join(
            uploadsDirectory,
            filename
        );

        fs.unlink(filePath, error => {

            if (error && error.code !== "ENOENT") {
                console.error(
                    "Media deletion error:",
                    error.message
                );
            }

        });

    });

};

// ==============================
// AUTHENTICATION MIDDLEWARE
// ==============================

const authenticateToken = (req, res, next) => {

    const authHeader = req.headers.authorization;
    const token = authHeader?.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            message: "Authentication required!"
        });
    }

    try {

        const decoded = jwt.verify(
            token,
            process.env.JWT_SECRET
        );

        req.user = decoded;

        next();

    } catch (error) {

        return res.status(403).json({
            message: "Invalid or expired token!"
        });

    }

};

// ==============================
// TEST BACKEND
// ==============================

app.get("/", (req, res) => {

    res.json({
        message: "MiserMarket Backend is running!"
    });

});

// ==============================
// TEST DATABASE
// ==============================

app.get("/test-db", async (req, res) => {

    try {

        const [result] = await db.query(
            "SELECT 1 AS test"
        );

        return res.json({
            message: "Database connected successfully!",
            result
        });

    } catch (error) {

        console.error("Database error:", error);

        return res.status(500).json({
            message: "Database connection failed!"
        });

    }

});

// ==============================
// REGISTER
// ==============================

app.post("/register", async (req, res) => {

    try {

        const { fullName, email, password } = req.body;

        if (
            !fullName?.trim() ||
            !email?.trim() ||
            !password
        ) {
            return res.status(400).json({
                message: "Please fill in all fields!"
            });
        }

        if (fullName.trim().length > 150) {
            return res.status(400).json({
                message: "Full name is too long!"
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                message: "Password must contain at least 8 characters!"
            });
        }

        const normalizedEmail = email.trim().toLowerCase();

        const [existingUser] = await db.query(
            "SELECT id FROM users WHERE email = ?",
            [normalizedEmail]
        );

        if (existingUser.length > 0) {
            return res.status(409).json({
                message: "This email is already registered!"
            });
        }

        const hashedPassword = await bcrypt.hash(
            password,
            12
        );

        const [result] = await db.query(
            `
            INSERT INTO users (fullname, email, password)
            VALUES (?, ?, ?)
            `,
            [
                fullName.trim(),
                normalizedEmail,
                hashedPassword
            ]
        );

        return res.status(201).json({

            message: "Account created successfully!",

            user: {
                id: result.insertId,
                fullname: fullName.trim(),
                email: normalizedEmail
            }

        });

    } catch (error) {

        console.error("Register error:", error);

        if (error.code === "ER_DUP_ENTRY") {
            return res.status(409).json({
                message: "This email is already registered!"
            });
        }

        return res.status(500).json({
            message: "Registration failed. Please try again!"
        });

    }

});

// ==============================
// LOGIN
// ==============================

app.post("/login", async (req, res) => {

    try {

        const { email, password, rememberMe } = req.body;

        if (!email?.trim() || !password) {
            return res.status(400).json({
                message: "Please enter email and password!"
            });
        }

        const normalizedEmail = email.trim().toLowerCase();

        const [users] = await db.query(
            "SELECT * FROM users WHERE email = ?",
            [normalizedEmail]
        );

        if (users.length === 0) {
            return res.status(401).json({
                message: "Invalid email or password!"
            });
        }

        const user = users[0];

        const passwordMatch = await bcrypt.compare(
            password,
            user.password
        );

        if (!passwordMatch) {
            return res.status(401).json({
                message: "Invalid email or password!"
            });
        }

        if (!process.env.JWT_SECRET) {
            throw new Error("JWT_SECRET is missing!");
        }

        const token = jwt.sign(
            {
                id: user.id,
                email: user.email
            },
            process.env.JWT_SECRET,
            {
                expiresIn: rememberMe ? "7d" : "1d"
            }
        );

        return res.status(200).json({

            message: "Login successful!",

            token,

            user: {
                id: user.id,
                fullname: user.fullname,
                email: user.email
            }

        });

    } catch (error) {

        console.error("Login error:", error);

        return res.status(500).json({
            message: "Login failed. Please try again!"
        });

    }

});

// ==============================
// GOOGLE LOGIN / REGISTER
// ==============================

app.post("/auth/google", async (req, res) => {

    try {

        const { credential, rememberMe } = req.body;

        if (!credential) {
            return res.status(400).json({
                message: "Google credential is missing!"
            });
        }

        if (
            !process.env.GOOGLE_CLIENT_ID ||
            !process.env.JWT_SECRET
        ) {
            return res.status(500).json({
                message: "Authentication configuration is missing!"
            });
        }

        const ticket = await googleClient.verifyIdToken({
            idToken: credential,
            audience: process.env.GOOGLE_CLIENT_ID
        });

        const payload = ticket.getPayload();

        if (
            !payload ||
            !payload.email ||
            payload.email_verified !== true
        ) {
            return res.status(401).json({
                message: "Google email is not verified!"
            });
        }

        const email = payload.email.trim().toLowerCase();

        const fullName =
            payload.name || email.split("@")[0];

        const [existingUsers] = await db.query(
            "SELECT * FROM users WHERE email = ?",
            [email]
        );

        let user;

        if (existingUsers.length > 0) {

            user = existingUsers[0];

        } else {

            const randomPassword = crypto
                .randomBytes(32)
                .toString("hex");

            const hashedPassword = await bcrypt.hash(
                randomPassword,
                12
            );

            const [result] = await db.query(
                `
                INSERT INTO users (fullname, email, password)
                VALUES (?, ?, ?)
                `,
                [
                    fullName,
                    email,
                    hashedPassword
                ]
            );

            user = {
                id: result.insertId,
                fullname: fullName,
                email
            };

        }

        const token = jwt.sign(
            {
                id: user.id,
                email: user.email
            },
            process.env.JWT_SECRET,
            {
                expiresIn: rememberMe ? "7d" : "1d"
            }
        );

        return res.status(200).json({

            message: "Google login successful!",

            token,

            user: {
                id: user.id,
                fullname: user.fullname,
                email: user.email
            }

        });

    } catch (error) {

        console.error(
            "Google authentication error:",
            error
        );

        return res.status(401).json({
            message: "Google authentication failed!"
        });

    }

});

// ==============================
// CREATE NEW LISTING
// ==============================

app.post(
    "/api/listings",
    authenticateToken,
    upload.array("media", 10),
    async (req, res) => {

        const files = req.files || [];

        try {

            const {
                firstName,
                lastName,
                phone,
                email,
                country,
                city,
                address,
                title,
                category,
                description,
                price,
                currency
            } = req.body;

            const requiredFields = [
                firstName,
                lastName,
                phone,
                email,
                country,
                address,
                title,
                category,
                description,
                price,
                currency
            ];

            if (
                requiredFields.some(
                    value => !String(value || "").trim()
                )
            ) {

                deleteUploadedFiles(files);

                return res.status(400).json({
                    message: "Please fill in all required fields!"
                });

            }

            if (
                Number.isNaN(Number(price)) ||
                Number(price) < 0
            ) {

                deleteUploadedFiles(files);

                return res.status(400).json({
                    message: "Please enter a valid price!"
                });

            }

            if (files.length === 0) {

                return res.status(400).json({
                    message: "Please upload at least one image or video!"
                });

            }

            const listingData = [

                req.user.id,

                firstName.trim(),
                lastName.trim(),
                phone.trim(),
                email.trim().toLowerCase(),

                country.trim(),
                city?.trim() || null,
                address.trim(),

                title.trim(),
                category.trim(),
                description.trim(),

                Number(price),
                currency.trim()

            ];

            const [listingResult] = await db.query(
                `
                INSERT INTO listings (
                    user_id,
                    first_name,
                    last_name,
                    phone,
                    email,
                    country,
                    city,
                    address,
                    title,
                    category,
                    description,
                    price,
                    currency
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                `,
                listingData
            );

            const listingId = listingResult.insertId;

            for (const file of files) {

                const filePath =
                    `/uploads/listings/${file.filename}`;

                const fileType = file.mimetype.startsWith("image/")
                    ? "image"
                    : "video";

                await db.query(
                    `
                    INSERT INTO listing_media (
                        listing_id,
                        file_path,
                        file_type,
                        original_name
                    )
                    VALUES (?, ?, ?, ?)
                    `,
                    [
                        listingId,
                        filePath,
                        fileType,
                        file.originalname
                    ]
                );

            }

            return res.status(201).json({

                message: "Listing published successfully!",

                listingId,

                mediaCount: files.length

            });

        } catch (error) {

            console.error("Create listing error:", error);

            deleteUploadedFiles(files);

            return res.status(500).json({
                message: "Failed to publish listing."
            });

        }

    }
);

// ==============================
// GET ALL LISTINGS
// ==============================

app.get("/api/listings", async (req, res) => {

    try {

        const [listings] = await db.query(`
            SELECT *
            FROM listings
            ORDER BY created_at DESC
        `);

        if (listings.length === 0) {
            return res.json([]);
        }

        const listingIds = listings.map(item => item.id);

        const placeholders = listingIds
            .map(() => "?")
            .join(",");

        const [media] = await db.query(
            `
            SELECT
                listing_id,
                file_path,
                file_type
            FROM listing_media
            WHERE listing_id IN (${placeholders})
            ORDER BY id ASC
            `,
            listingIds
        );

        const mediaMap = new Map();

        media.forEach(file => {

            if (!mediaMap.has(file.listing_id)) {
                mediaMap.set(file.listing_id, []);
            }

            mediaMap.get(file.listing_id).push({
                file_path: file.file_path,
                file_type: file.file_type
            });

        });

        const result = listings.map(listing => ({
            ...listing,
            media: mediaMap.get(listing.id) || []
        }));

        return res.json(result);

    } catch (error) {

        console.error("Get listings error:", error);

        return res.status(500).json({
            message: "Failed to fetch listings."
        });

    }

});

// ==============================
// GET MY LISTINGS
// ==============================

app.get(
    "/api/listings/my",
    authenticateToken,
    async (req, res) => {

        try {

            const userId = req.user.id;

            const [rows] = await db.query(
                `
                SELECT
                    l.*,
                    lm.file_path,
                    lm.file_type,
                    lm.original_name,
                    (
                        SELECT COUNT(*)
                        FROM listing_views lv
                        WHERE lv.listing_id = l.id
                    ) AS views
                FROM listings l
                LEFT JOIN listing_media lm
                    ON l.id = lm.listing_id
                WHERE l.user_id = ?
                ORDER BY l.created_at DESC
                `,
                [userId]
            );

            const listingsMap = {};

            rows.forEach(row => {

                if (!listingsMap[row.id]) {

                    listingsMap[row.id] = {
                        ...row,
                        views: Number(row.views || 0),
                        media: []
                    };

                    delete listingsMap[row.id].file_path;
                    delete listingsMap[row.id].file_type;
                    delete listingsMap[row.id].original_name;

                }

                if (row.file_path) {

                    listingsMap[row.id].media.push({
                        file_path: row.file_path,
                        file_type: row.file_type,
                        original_name: row.original_name
                    });

                }

            });

            return res.json({
                success: true,
                listings: Object.values(listingsMap)
            });

        } catch (error) {

            console.error(
                "Gabim gjatë marrjes së shpalljeve:",
                error
            );

            return res.status(500).json({
                success: false,
                message: "Gabim gjatë marrjes së shpalljeve"
            });

        }

    }
);

// ==============================
// COUNT LISTING VIEWS
// ==============================

app.post("/api/listings/:id/view", async (req, res) => {

    try {

        const listingId = Number(req.params.id);
        const { visitorId } = req.body;

        if (
            !Number.isInteger(listingId) ||
            listingId <= 0 ||
            typeof visitorId !== "string" ||
            !/^[a-zA-Z0-9-]{10,100}$/.test(visitorId)
        ) {
            return res.status(400).json({
                message: "Invalid view data!"
            });
        }

        const [result] = await db.query(
            `
            INSERT INTO listing_views
            (listing_id, visitor_id)
            SELECT id, ?
            FROM listings
            WHERE id = ?
            `,
            [visitorId, listingId]
        );

        return res.json({
            counted: result.affectedRows > 0
        });

    } catch (error) {

        console.error("View tracking error:", error);

        return res.status(500).json({
            message: "Failed to track view."
        });

    }

});

// ==============================
// UPDATE LISTING + DELETE MEDIA
// ==============================

app.put(
    "/api/listings/:id",
    authenticateToken,
    upload.array("media", 10),
    async (req, res) => {

        const uploadedFiles = req.files || [];

        try {

            const listingId = Number(req.params.id);
            const userId = req.user.id;

            if (
                !Number.isInteger(listingId) ||
                listingId <= 0
            ) {

                deleteUploadedFiles(uploadedFiles);

                return res.status(400).json({
                    success: false,
                    message: "ID e shpalljes nuk është valide."
                });

            }

            // Check ownership
            const [listings] = await db.query(
                `
                SELECT id
                FROM listings
                WHERE id = ? AND user_id = ?
                `,
                [listingId, userId]
            );

            if (listings.length === 0) {

                deleteUploadedFiles(uploadedFiles);

                return res.status(404).json({
                    success: false,
                    message: "Shpallja nuk u gjet ose nuk të takon ty."
                });

            }

            // Read media paths to remove
            let removedMedia = [];

            if (req.body.removedMedia) {

                try {

                    removedMedia = JSON.parse(
                        req.body.removedMedia
                    );

                } catch (error) {

                    deleteUploadedFiles(uploadedFiles);

                    return res.status(400).json({
                        success: false,
                        message: "Lista e mediave për fshirje nuk është valide."
                    });

                }

            }

            if (
                !Array.isArray(removedMedia) ||
                !removedMedia.every(
                    item => typeof item === "string"
                )
            ) {

                deleteUploadedFiles(uploadedFiles);

                return res.status(400).json({
                    success: false,
                    message: "Të dhënat e mediave nuk janë valide."
                });

            }

            removedMedia = [...new Set(removedMedia)];

            // Get existing media
            const [existingMedia] = await db.query(
                `
                SELECT file_path
                FROM listing_media
                WHERE listing_id = ?
                `,
                [listingId]
            );

            const existingPaths = new Set(
                existingMedia.map(item => item.file_path)
            );

            // Only allow deletion of this listing's media
            const pathsToDelete = removedMedia.filter(
                filePath => existingPaths.has(filePath)
            );

            // Calculate final media count
            const remainingCount =
                existingMedia.length - pathsToDelete.length;

            const finalMediaCount =
                remainingCount + uploadedFiles.length;

            if (finalMediaCount > 10) {

                deleteUploadedFiles(uploadedFiles);

                return res.status(400).json({
                    success: false,
                    message: "Mund të kesh maksimumi 10 foto/video për një shpallje."
                });

            }

            if (finalMediaCount < 1) {

                deleteUploadedFiles(uploadedFiles);

                return res.status(400).json({
                    success: false,
                    message: "Shpallja duhet të ketë të paktën një foto ose video."
                });

            }

            // Listing fields
            const {
                firstName,
                lastName,
                phone,
                email,
                country,
                city,
                address,
                title,
                category,
                description,
                price,
                currency
            } = req.body;

            if (
                !firstName?.trim() ||
                !lastName?.trim() ||
                !phone?.trim() ||
                !email?.trim() ||
                !country?.trim() ||
                !title?.trim() ||
                !category?.trim() ||
                !description?.trim() ||
                price === undefined ||
                price === "" ||
                !currency?.trim()
            ) {

                deleteUploadedFiles(uploadedFiles);

                return res.status(400).json({
                    success: false,
                    message: "Plotëso të gjitha fushat e detyrueshme."
                });

            }

            if (
                !Number.isFinite(Number(price)) ||
                Number(price) < 0
            ) {

                deleteUploadedFiles(uploadedFiles);

                return res.status(400).json({
                    success: false,
                    message: "Çmimi nuk është valid."
                });

            }

            // Update listing information
            await db.query(
                `
                UPDATE listings SET
                    first_name = ?,
                    last_name = ?,
                    phone = ?,
                    email = ?,
                    country = ?,
                    city = ?,
                    address = ?,
                    title = ?,
                    category = ?,
                    description = ?,
                    price = ?,
                    currency = ?
                WHERE id = ? AND user_id = ?
                `,
                [
                    firstName.trim(),
                    lastName.trim(),
                    phone.trim(),
                    email.trim().toLowerCase(),
                    country.trim(),
                    city?.trim() || null,
                    address?.trim() || "",
                    title.trim(),
                    category.trim(),
                    description.trim(),
                    Number(price),
                    currency.trim(),
                    listingId,
                    userId
                ]
            );

            // Delete selected media from database
            if (pathsToDelete.length > 0) {

                const placeholders = pathsToDelete
                    .map(() => "?")
                    .join(",");

                await db.query(
                    `
                    DELETE FROM listing_media
                    WHERE listing_id = ?
                    AND file_path IN (${placeholders})
                    `,
                    [
                        listingId,
                        ...pathsToDelete
                    ]
                );

            }

            // Delete physical media files
            deleteListingMediaFiles(
                pathsToDelete.map(file_path => ({ file_path }))
            );

            // Add new media
            if (uploadedFiles.length > 0) {

                const mediaValues = uploadedFiles.map(file => [
                    listingId,
                    `/uploads/listings/${file.filename}`,
                    file.mimetype.startsWith("video/")
                        ? "video"
                        : "image",
                    file.originalname
                ]);

                await db.query(
                    `
                    INSERT INTO listing_media
                    (
                        listing_id,
                        file_path,
                        file_type,
                        original_name
                    )
                    VALUES ?
                    `,
                    [mediaValues]
                );

            }

            return res.json({

                success: true,

                message: "Shpallja u përditësua me sukses!",

                removedMediaCount: pathsToDelete.length,

                addedMediaCount: uploadedFiles.length,

                totalMedia: finalMediaCount

            });

        } catch (error) {

            console.error("Edit listing error:", error);

            deleteUploadedFiles(uploadedFiles);

            return res.status(500).json({
                success: false,
                message: "Ndodhi një gabim gjatë përditësimit."
            });

        }

    }
);

// ==============================
// DELETE LISTING
// ==============================

app.delete(
    "/api/listings/:id",
    authenticateToken,
    async (req, res) => {

        try {

            const listingId = Number(req.params.id);
            const userId = req.user.id;

            if (
                !Number.isInteger(listingId) ||
                listingId <= 0
            ) {
                return res.status(400).json({
                    success: false,
                    message: "ID e shpalljes nuk është valide."
                });
            }

            // Check ownership
            const [listings] = await db.query(
                `
                SELECT id
                FROM listings
                WHERE id = ? AND user_id = ?
                `,
                [listingId, userId]
            );

            if (listings.length === 0) {
                return res.status(404).json({
                    success: false,
                    message: "Shpallja nuk u gjet."
                });
            }

            // Get media before deleting
            const [media] = await db.query(
                `
                SELECT file_path
                FROM listing_media
                WHERE listing_id = ?
                `,
                [listingId]
            );

            // Delete media records
            await db.query(
                "DELETE FROM listing_media WHERE listing_id = ?",
                [listingId]
            );

            // Delete views
            await db.query(
                "DELETE FROM listing_views WHERE listing_id = ?",
                [listingId]
            );

            // Delete listing
            await db.query(
                `
                DELETE FROM listings
                WHERE id = ? AND user_id = ?
                `,
                [listingId, userId]
            );

            // Delete physical media files
            deleteListingMediaFiles(media);

            return res.json({
                success: true,
                message: "Shpallja u fshi me sukses!"
            });

        } catch (error) {

            console.error("Delete listing error:", error);

            return res.status(500).json({
                success: false,
                message: "Ndodhi një gabim gjatë fshirjes."
            });

        }

    }
);

// ==============================
// MULTER ERROR HANDLER
// ==============================

app.use((error, req, res, next) => {

    if (error instanceof multer.MulterError) {

        if (error.code === "LIMIT_FILE_SIZE") {
            return res.status(400).json({
                message: "Each file must be smaller than 50 MB!"
            });
        }

        if (error.code === "LIMIT_FILE_COUNT") {
            return res.status(400).json({
                message: "You can upload a maximum of 10 files!"
            });
        }

        return res.status(400).json({
            message: error.message
        });

    }

    if (error) {

        console.error("Server error:", error);

        return res.status(400).json({
            message: error.message || "Something went wrong!"
        });

    }

    next();

});

// ==============================
// START SERVER
// ==============================

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => {

    console.log(
        `Misermarket server running on port ${PORT}`
    );

});
