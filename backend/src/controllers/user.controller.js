import httpStatus from "http-status";
import { User } from "../models/user.model.js";
import bcrypt from "bcrypt";
import crypto from "crypto";
import { Meeting } from "../models/meeting.model.js";


// ====================== REGISTER ======================
const register = async (req, res) => {
    const { name, username, password } = req.body;

    try {
        // validation
        if (!name || !username || !password) {
            return res.status(httpStatus.BAD_REQUEST).json({
                message: "Name, username and password are required"
            });
        }

        // check existing user
        const existingUser = await User.findOne({ username });

        if (existingUser) {
            return res.status(httpStatus.CONFLICT).json({
                message: "User already exists"
            });
        }

        // hash password (SAFE CHECK)
        const hashedPassword = await bcrypt.hash(password, 10);

        // create user
        const newUser = new User({
            name,
            username,
            password: hashedPassword
        });

        await newUser.save();

        return res.status(httpStatus.CREATED).json({
            message: "User Registered Successfully"
        });

    } catch (e) {
        return res.status(httpStatus.INTERNAL_SERVER_ERROR).json({
            message: `Something went wrong: ${e.message}`
        });
    }
};



// ====================== LOGIN ======================
const login = async (req, res) => {
    const { username, password } = req.body;

    try {
        // validation
        if (!username || !password) {
            return res.status(httpStatus.BAD_REQUEST).json({
                message: "Username and password required"
            });
        }

        // find user
        const user = await User.findOne({ username });

        if (!user) {
            return res.status(httpStatus.NOT_FOUND).json({
                message: "User not found"
            });
        }

        // compare password
        const isPasswordCorrect = await bcrypt.compare(password, user.password);

        if (!isPasswordCorrect) {
            return res.status(httpStatus.UNAUTHORIZED).json({
                message: "Invalid credentials"
            });
        }

        // generate token
        const token = crypto.randomBytes(20).toString("hex");

        user.token = token;
        await user.save();

        return res.status(httpStatus.OK).json({
            message: "Login successful",
            token
        });

    } catch (e) {
        return res.status(httpStatus.INTERNAL_SERVER_ERROR).json({
            message: `Something went wrong: ${e.message}`
        });
    }
};



// ====================== ADD TO HISTORY ======================
const addToHistory = async (req, res) => {
    const { token, meeting_code } = req.body;

    try {
        if (!token || !meeting_code) {
            return res.status(httpStatus.BAD_REQUEST).json({
                message: "Token and meeting_code required"
            });
        }

        const user = await User.findOne({ token });

        if (!user) {
            return res.status(httpStatus.UNAUTHORIZED).json({
                message: "Invalid token"
            });
        }

        const newMeeting = new Meeting({
            user_id: user.username,
            meetingCode: meeting_code
        });

        await newMeeting.save();

        return res.status(httpStatus.CREATED).json({
            message: "Added to history"
        });

    } catch (e) {
        return res.status(httpStatus.INTERNAL_SERVER_ERROR).json({
            message: `Something went wrong: ${e.message}`
        });
    }
};



// ====================== GET HISTORY ======================
const getUserHistory = async (req, res) => {
    const { token } = req.query;

    try {
        if (!token) {
            return res.status(httpStatus.BAD_REQUEST).json({
                message: "Token required"
            });
        }

        const user = await User.findOne({ token });

        if (!user) {
            return res.status(httpStatus.UNAUTHORIZED).json({
                message: "Invalid token"
            });
        }

        const meetings = await Meeting.find({ user_id: user.username });

        return res.status(httpStatus.OK).json(meetings);

    } catch (e) {
        return res.status(httpStatus.INTERNAL_SERVER_ERROR).json({
            message: `Something went wrong: ${e.message}`
        });
    }
};



// ====================== EXPORT ======================
export {
    register,
    login,
    addToHistory,
    getUserHistory
};