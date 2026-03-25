import { asyncHandler } from '../utils/asyncHandler.js';
import { ApiError } from '../utils/ApiError.js';
import { ApiResponse } from '../utils/ApiResponse.js';
import { User } from '../models/user.model.js';
import { uploadOnCloudinary } from '../utils/cloudinary.js';

const registerUser = asyncHandler(async (req, res) => {
    //check if user exists
    console.log(req.body);

    const { email, password , fullName ,username ,} = req.body;
    console.log(email);
    //validate - not empty
    if([email, password , fullName ,username].some((field) => !field?.trim()==='')) {
        throw new ApiError(400, 'All fields are required');
    }
    //check if user already exists - username or email
    const userExists = await User.findOne({ $or: [{ email }, { username }] });
    if (userExists) {
        throw new ApiError(400, 'User already exists with this email or username');
    }
    //check for the images, check for the avataer,
    console.log(req.files);

    const avatarLocalPath =req.files?.avatar[0]?.path || null;
    const coverImageLocalPath = req.files?.coverImage[0]?.path || null;

    //check if avatar image is provided as it is required, cover image is optional
    console.log(avatarLocalPath);

    if (!avatarLocalPath) {
        throw new ApiError(400, 'Avatar image is required');
    }

    //upload the images to cloudinary

    const avatar= await uploadOnCloudinary(avatarLocalPath, 'avatars');
    const coverImage= await uploadOnCloudinary(coverImageLocalPath , 'covers');
    console.log(avatar, coverImage);
    if(!avatar){
        throw new ApiError(500, 'Failed to upload avatar image');
    }

    //create the user
    const user = await User.create({
        email,
        password,
        fullName,
        username:username.toLowerCase(),
        avatar: avatar.url,
        coverImage: coverImage?.url || null,   
    });

    //remove password from the reference token feild from response 
    const createdUser    = await User.findById(user._id).select('-password -refreshToken');

    //check if user created successfully
    if(!createdUser){
        throw new ApiError(500, 'Failed to create user');
    }

    //return the response
   return res.status(201).json(
        new ApiResponse(201, 'User registered successfully', createdUser)
    );

});

export {registerUser};